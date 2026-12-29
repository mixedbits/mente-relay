//! Return over a new socket after the pairing connection is gone.
use super::{Socket, relay_packet};
use ed25519_dalek::{Signer, SigningKey};
use menterelay_lab::{Device, Mode, Result, Role, pairing::Record};
use tungstenite::Message;

pub struct SavedPhone<'a> {
    pub device: &'a Device,
    pub signing: &'a SigningKey,
    pub grant: &'a [u8; 372],
    pub desktop: [u8; 32],
    pub origin: &'a str,
    pub room: [u8; 32],
}

impl SavedPhone<'_> {
    pub fn resume(
        &self,
        phone: &mut Socket,
        ws: &mut Socket,
        desktop: &Device,
        record: &Record,
        current: u64,
    ) -> Result<()> {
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
            || offer[0] != 9
            || notice.len() != 49
            || notice[..17] != offer[..]
            || notice[17..] != record.signing
            || current != record.learner
        {
            return Err("Unapproved phone".into());
        }
        let id: [u8; 16] = offer[1..].try_into()?;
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
        let confirm =
            handset.seal(&[id.as_slice(), self.signing.verifying_key().as_bytes()].concat())?;
        let opened = computer.open(&relay_packet(phone, ws, 10, &id, &confirm)?)?;
        record.check_return(current, &id, &opened)?;
        let ack = computer.seal(&id)?;
        if handset.open(&relay_packet(ws, phone, 11, &id, &ack)?)? != id {
            return Err("Return refused".into());
        }
        Ok(())
    }
}
