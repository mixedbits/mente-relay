//! Desktop-side layout and audience checks. The relay verifies the issuer and current time.
use crate::Result;
use sha2::{Digest, Sha256};

pub struct DesktopPass([u8; 162]);

impl DesktopPass {
    pub fn parse(token: &str, public: &[u8; 32], origin: &str) -> Result<Self> {
        if token.len() != 324
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("Invalid service pass encoding".into());
        }
        let mut body = [0; 162];
        for (i, byte) in body.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&token[2 * i..2 * i + 2], 16)?;
        }
        let issued = u64::from_be_bytes(body[50..58].try_into()?);
        let expires = u64::from_be_bytes(body[58..66].try_into()?);
        if body[..2] != [1, 1]
            || body[18..50] != *public
            || body[66..98] != Sha256::digest(origin.as_bytes())[..]
            || expires <= issued
            || expires - issued > 90 * 86400
        {
            return Err("Invalid service pass body".into());
        }
        Ok(Self(body))
    }
    pub fn proof_input(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        if challenge.len() != 32 {
            return Err("Invalid challenge length".into());
        }
        let mut input = b"menterelay/v1/desktop-proof\0".to_vec();
        input.extend_from_slice(&self.0[..98]);
        input.extend(challenge);
        Ok(input)
    }
}

pub struct Invitation {
    pub envelope: [u8; 372],
    deadline: std::time::Instant,
    claimed: bool,
}

impl DesktopPass {
    pub fn invite(
        &self,
        key: &ed25519_dalek::SigningKey,
        channel: &[u8; 32],
        relay_time: u64,
    ) -> Result<Invitation> {
        use ed25519_dalek::Signer;
        let start = u64::from_be_bytes(self.0[50..58].try_into()?);
        let end = u64::from_be_bytes(self.0[58..66].try_into()?);
        if relay_time < start
            || relay_time >= end
            || key.verifying_key().as_bytes() != &self.0[18..50]
        {
            return Err("Invalid invitation context".into());
        }
        let ttl = (end - relay_time).min(300);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(ttl);
        let mut envelope = [0u8; 372];
        envelope[..162].copy_from_slice(&self.0);
        let body = &mut envelope[162..308];
        body[..2].copy_from_slice(&[1, 2]);
        body[2..18].copy_from_slice(&self.0[2..18]);
        getrandom::fill(&mut body[18..34])?;
        body[34..66].copy_from_slice(&Sha256::digest(&self.0[18..50]));
        body[66..98].copy_from_slice(&self.0[66..98]);
        body[98..130].copy_from_slice(&Sha256::digest(channel));
        body[130..138].copy_from_slice(&relay_time.to_be_bytes());
        body[138..].copy_from_slice(&(relay_time + ttl).to_be_bytes());
        let mut signed = b"menterelay/v1/invitation\0".to_vec();
        signed.extend_from_slice(body);
        envelope[308..].copy_from_slice(&key.sign(&signed).to_bytes());
        Ok(Invitation {
            envelope,
            deadline,
            claimed: false,
        })
    }
}

impl Invitation {
    pub fn registration(&self) -> Vec<u8> {
        let mut frame = vec![2];
        frame.extend_from_slice(&self.envelope[180..196]);
        frame.extend_from_slice(&self.envelope[300..308]);
        frame.extend(Sha256::digest(self.envelope));
        frame
    }

    pub fn claim(&mut self, id: &[u8]) -> bool {
        let fresh = !self.claimed;
        self.claimed = true;
        fresh && std::time::Instant::now() < self.deadline && self.envelope[180..196] == *id
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn shared_desktop_layout() -> Result<()> {
        let fields: HashMap<_, _> = include_str!("../fixtures/desktop-v1.txt")
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        let bytes = |name: &str| {
            fields[name]
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let public = bytes("public").try_into().unwrap();
        let origin = fields["origin"];
        let token = format!("{}{}", fields["body"], "00".repeat(64));
        let pass = DesktopPass::parse(&token, &public, origin)?;
        assert_eq!(pass.0[2..18], bytes("id"));
        assert_eq!(
            pass.0[50..58],
            fields["issued"].parse::<u64>()?.to_be_bytes()
        );
        assert_eq!(
            pass.0[58..66],
            fields["expires"].parse::<u64>()?.to_be_bytes()
        );
        assert_eq!(pass.proof_input(&bytes("challenge"))?, bytes("proof_input"));
        assert!(DesktopPass::parse(&token, &public, "wss://other.invalid").is_err());
        assert!(DesktopPass::parse(&token, &[1; 32], origin).is_err());
        for bad in [
            token[..323].to_owned(),
            token.to_uppercase(),
            format!("{}z", &token[..323]),
            format!("02{}", &token[2..]),
            format!("0102{}", &token[4..]),
        ] {
            assert!(DesktopPass::parse(&bad, &public, origin).is_err());
        }
        for n in [31, 33] {
            assert!(pass.proof_input(&vec![0; n]).is_err());
        }
        Ok(())
    }

    #[test]
    fn invitation_uses_relay_time_and_monotonic_deadline() -> Result<()> {
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut pass = DesktopPass([0; 162]);
        pass.0[18..50].copy_from_slice(key.verifying_key().as_bytes());
        pass.0[50..58].copy_from_slice(&100u64.to_be_bytes());
        pass.0[58..66].copy_from_slice(&500u64.to_be_bytes());
        let channel = crate::Device::generate()?.public;
        assert!(pass.invite(&key, &channel, 99).is_err());
        assert!(pass.invite(&key, &channel, 500).is_err());
        let mut first = pass.invite(&key, &channel, 100)?;
        assert_eq!(first.envelope[300..308], 400u64.to_be_bytes());
        assert_eq!(first.envelope[260..292], Sha256::digest(channel)[..]);
        let mut last = pass.invite(&key, &channel, 499)?;
        assert_eq!(last.envelope[300..308], 500u64.to_be_bytes());
        let id = first.envelope[180..196].to_vec();
        first.deadline = std::time::Instant::now();
        assert!(!first.claim(&id));
        assert!(!last.claim(&id));
        let correct = last.envelope[180..196].to_vec();
        assert!(!last.claim(&correct));
        Ok(())
    }
}
