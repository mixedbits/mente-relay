//! Local endpoint confirmation. Learner identity never crosses the relay.
use crate::{
    Result,
    admission::{DesktopPass, Invitation},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::time::{Duration, Instant};

fn binding(hash: &[u8; 32], keys: &[u8]) -> Vec<u8> {
    [b"menterelay/v1/pair\0".as_slice(), hash, keys].concat()
}

pub fn confirmation(hash: &[u8; 32], channel: &[u8; 32], key: &SigningKey) -> Vec<u8> {
    let mut keys = [channel.as_slice(), key.verifying_key().as_bytes()].concat();
    let proof = key.sign(&binding(hash, &keys));
    keys.extend(proof.to_bytes());
    keys
}

#[non_exhaustive]
pub struct Record {
    pub learner: u64,
    pub channel: [u8; 32],
    pub signing: [u8; 32],
}

pub struct Pending {
    record: Record,
    deadline: Instant,
}

impl Pending {
    pub fn verify(
        invite: Invitation,
        learner: u64,
        peer: [u8; 32],
        hash: [u8; 32],
        message: &[u8],
    ) -> Result<Self> {
        if !invite.claimed()
            || message.len() != 128
            || message[..32] != peer
            || Instant::now() >= invite.deadline
        {
            return Err("Unexpected phone".into());
        }
        let signing = message[32..64].try_into()?;
        VerifyingKey::from_bytes(&signing)?.verify_strict(
            &binding(&hash, &message[..64]),
            &Signature::from_slice(&message[64..])?,
        )?;
        Ok(Self {
            record: Record {
                learner,
                channel: peer,
                signing,
            },
            deadline: invite
                .deadline
                .min(Instant::now() + Duration::from_secs(30)),
        })
    }

    // Consuming the prompt prevents a second decision or a retry after refusal.
    pub fn decide(self, approved: bool, current: u64, store: &mut Option<Record>) -> Result<()> {
        if !approved
            || self.record.learner != current
            || Instant::now() >= self.deadline
            || store.is_some()
        {
            return Err("Pairing declined".into());
        }
        *store = Some(self.record);
        Ok(())
    }
}

impl Record {
    pub fn check_handoff(
        &self,
        current: u64,
        id: &[u8; 16],
        opened: &[u8],
        active: Option<[u8; 32]>,
    ) -> Result<()> {
        let identity = if active.is_some_and(|key| key != self.signing) {
            opened
                .strip_suffix(&[1])
                .ok_or("Missing takeover request")?
        } else {
            opened
        };
        self.check_return(current, id, identity)
    }
    pub fn check_return(&self, current: u64, id: &[u8; 16], opened: &[u8]) -> Result<()> {
        if current != self.learner
            || opened.len() != 48
            || opened[..16] != *id
            || opened[16..] != self.signing
        {
            return Err("Return identity mismatch".into());
        }
        Ok(())
    }
    pub fn grant(&self, pass: &DesktopPass, key: &SigningKey, time: u64) -> Result<[u8; 372]> {
        pass.child(key, 3, &self.signing, time)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn return_requires_current_learner_and_bound_channel_message() {
        let record = Record {
            learner: 1,
            channel: [1; 32],
            signing: [2; 32],
        };
        let id = [3; 16];
        let mut opened = [id.as_slice(), &record.signing].concat();
        assert!(record.check_return(1, &id, &opened).is_ok());
        assert!(record.check_return(2, &id, &opened).is_err());
        assert!(record.check_return(1, &[4; 16], &opened).is_err());
        assert!(record.check_return(1, &id, &opened[..47]).is_err());
        let different = Some([5; 32]);
        assert!(record.check_handoff(1, &id, &opened, different).is_err());
        assert!(
            record
                .check_handoff(1, &id, &opened, Some(record.signing))
                .is_ok()
        );
        opened.push(1);
        assert!(record.check_handoff(1, &id, &opened, different).is_ok());
        assert!(record.check_handoff(2, &id, &opened, different).is_err());
        assert!(record.check_handoff(1, &id, &opened, None).is_err());
        opened.pop();
        opened[16] ^= 1;
        assert!(record.check_return(1, &id, &opened).is_err());
    }
    #[test]
    fn approval_is_local_single_use_and_learner_bound() {
        let prompt = || Pending {
            record: Record {
                learner: 1,
                channel: [1; 32],
                signing: [2; 32],
            },
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut store = None;
        assert!(prompt().decide(false, 1, &mut store).is_err());
        assert!(prompt().decide(true, 2, &mut store).is_err());
        let mut late = prompt();
        late.deadline = Instant::now();
        assert!(late.decide(true, 1, &mut store).is_err());
        assert!(store.is_none());
        prompt().decide(true, 1, &mut store).unwrap();
        assert!(prompt().decide(true, 1, &mut store).is_err());
        assert_eq!(store.unwrap().learner, 1);
    }
}
