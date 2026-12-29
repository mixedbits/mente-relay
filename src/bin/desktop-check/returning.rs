//! Return over a new socket after the pairing connection is gone.
use super::{Socket, decision, relay_packet};
use ed25519_dalek::{Signer, SigningKey};
use menterelay_lab::{Device, Mode, Result, Role, pairing::Record};
use tungstenite::Message;

pub struct SavedPhone<'a> {
    pub device: Device,
    pub signing: SigningKey,
    pub grant: zeroize::Zeroizing<[u8; 372]>,
    pub desktop: [u8; 32],
    pub origin: &'a str,
    pub room: [u8; 32],
}

pub struct Session {
    pub learner: u64,
    pub active: Option<[u8; 32]>,
}

impl SavedPhone<'_> {
    pub fn resume(
        &self,
        phone: &mut Socket,
        ws: &mut Socket,
        desktop: &Device,
        record: &Record,
        session: &mut Session,
        input: &mut impl std::io::BufRead,
    ) -> Result<bool> {
        let current = session.learner;
        let takeover = session.active.is_some_and(|key| key != record.signing);
        let Message::Binary(nonce) = phone.read()? else {
            return Err("Missing challenge".into());
        };
        if nonce.len() != 32 {
            return Err("Invalid challenge".into());
        }
        let proof = [
            b"menterelay/v1/phone-proof\0".as_slice(),
            &self.grant[162..308],
            &nonce,
        ]
        .concat();
        phone.send(Message::Binary(
            self.signing.sign(&proof).to_bytes().to_vec().into(),
        ))?;
        let Message::Binary(offer) = phone.read()? else {
            return Err("Missing offer".into());
        };
        let Message::Binary(notice) = ws.read()? else {
            return Err("Missing notice".into());
        };
        if offer.len() != 17
            || offer[0] != (if takeover { 13 } else { 9 })
            || notice.len() != 49
            || notice[..17] != offer[..]
            || notice[17..] != record.signing
            || current != record.learner
        {
            return Err("Unapproved phone".into());
        }
        let id: [u8; 16] = offer[1..].try_into()?;
        let cancel = |ws: &mut Socket| -> Result<bool> {
            let frame = [&[12u8][..], &id].concat();
            ws.send(Message::Binary(frame.clone().into()))?;
            if ws.read()? != Message::Binary(frame.into()) {
                return Err("Cancellation failed".into());
            }
            Ok(false)
        };
        if takeover && !decision(input, "request", "takeover")? {
            return cancel(ws);
        }
        let mut a = self.device.start(
            Role::Phone {
                desktop: self.desktop,
            },
            Mode::Resume,
            self.room,
            self.origin,
        )?;
        let mut b = desktop.start(Role::Desktop, Mode::Resume, self.room, self.origin)?;
        b.receive(&relay_packet(phone, ws, 10, &id, &a.send()?)?)?;
        a.receive(&relay_packet(ws, phone, 10, &id, &b.send()?)?)?;
        let mut handset = a.finish(&self.desktop)?;
        let mut computer = b.finish(&record.channel)?;
        let mut identity = [id.as_slice(), self.signing.verifying_key().as_bytes()].concat();
        if takeover {
            identity.push(1);
        }
        let confirm = handset.seal(&identity)?;
        let opened = computer.open(&relay_packet(phone, ws, 10, &id, &confirm)?)?;
        record.check_handoff(session.learner, &id, &opened, session.active)?;
        if takeover && !decision(input, "switch", "approve")? {
            return cancel(ws);
        }
        let accept = if takeover { 14 } else { 11 };
        let ack = computer.seal(&id)?;
        if handset.open(&relay_packet(ws, phone, accept, &id, &ack)?)? != id {
            return Err("Return refused".into());
        }
        session.active = Some(record.signing);
        Ok(true)
    }
}
