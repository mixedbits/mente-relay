//! Endpoint channel shared by the simulated devices. Identity storage belongs to the host.
pub mod admission;
pub mod pairing;
pub mod snapshot;

use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const MAX_FRAME: usize = 65536 - 5; // room's type and channel
pub const MAX_PLAIN: usize = MAX_FRAME - 16;

pub struct Device {
    secret: Zeroizing<Vec<u8>>,
    pub public: [u8; 32],
}
pub enum Mode<'a> {
    Pair {
        invitation: [u8; 16],
        secret: &'a [u8; 32],
    },
    Resume,
}
#[derive(Clone, Copy)]
pub enum Role {
    Phone { desktop: [u8; 32] },
    Desktop,
}
pub struct Handshake(HandshakeState);
pub struct Channel(TransportState);

impl Device {
    pub fn generate() -> Result<Self> {
        let kp = Builder::new("Noise_IK_25519_ChaChaPoly_SHA256".parse()?).generate_keypair()?;
        Ok(Self {
            secret: Zeroizing::new(kp.private),
            public: kp.public.as_slice().try_into()?,
        })
    }
    pub fn start(&self, role: Role, mode: Mode, room: [u8; 32], origin: &str) -> Result<Handshake> {
        let mut context = b"menterelay/lab-v1/phone-to-desktop\0".to_vec();
        context.extend(u16::try_from(origin.len())?.to_be_bytes());
        context.extend(origin.as_bytes());
        context.extend(room);
        let builder = match mode {
            Mode::Pair { invitation, secret } => {
                context.push(1);
                context.extend(invitation);
                Builder::new("Noise_XKpsk3_25519_ChaChaPoly_SHA256".parse()?).psk(3, secret)?
            }
            Mode::Resume => {
                context.push(2);
                Builder::new("Noise_IK_25519_ChaChaPoly_SHA256".parse()?)
            }
        }
        .prologue(&context)?
        .local_private_key(&self.secret)?;
        Ok(Handshake(match role {
            Role::Phone { desktop } => builder.remote_public_key(&desktop)?.build_initiator()?,
            Role::Desktop => builder.build_responder()?,
        }))
    }
}
impl Handshake {
    pub fn send(&mut self) -> Result<Vec<u8>> {
        let mut out = vec![0; 256];
        let n = self.0.write_message(&[], &mut out)?;
        out.truncate(n);
        Ok(out)
    }
    pub fn receive(&mut self, packet: &[u8]) -> Result<()> {
        if packet.len() > 256 || self.0.read_message(packet, &mut [0; 256])? != 0 {
            return Err("unexpected handshake payload".into());
        }
        Ok(())
    }
    pub fn pairing_peer(&self) -> Result<([u8; 32], [u8; 32])> {
        if !self.0.is_handshake_finished() {
            return Err("Handshake incomplete".into());
        }
        Ok((
            self.0
                .get_remote_static()
                .ok_or("Missing peer")?
                .try_into()?,
            self.0.get_handshake_hash().try_into()?,
        ))
    }
    pub fn finish(self, expected: &[u8; 32]) -> Result<Channel> {
        if self.0.get_remote_static() != Some(expected.as_slice()) {
            return Err("unrecognized peer".into());
        }
        Ok(Channel(self.0.into_transport_mode()?))
    }
}
impl Channel {
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_PLAIN {
            return Err("payload too large".into());
        }
        let mut out = vec![0; data.len() + 16];
        self.0.write_message(data, &mut out)?;
        Ok(out)
    }
    pub fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_FRAME {
            return Err("message too large".into());
        }
        let mut out = vec![0; data.len()];
        let n = self.0.read_message(data, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn exchange(
        pair: bool,
        wrong_room: bool,
        wrong_secret: bool,
        unknown: bool,
    ) -> Result<(Channel, Channel)> {
        let p = Device::generate()?;
        let d = Device::generate()?;
        let mode = |key| {
            if pair {
                Mode::Pair {
                    invitation: [2; 16],
                    secret: key,
                }
            } else {
                Mode::Resume
            }
        };
        let mut a = p.start(
            Role::Phone { desktop: d.public },
            mode(&[1; 32]),
            [0; 32],
            "lab",
        )?;
        let mut b = d.start(
            Role::Desktop,
            mode(if wrong_secret { &[3; 32] } else { &[1; 32] }),
            [wrong_room as u8; 32],
            "lab",
        )?;
        b.receive(&a.send()?)?;
        a.receive(&b.send()?)?;
        if pair {
            b.receive(&a.send()?)?;
        }
        Ok((
            a.finish(&d.public)?,
            b.finish(if unknown { &[0; 32] } else { &p.public })?,
        ))
    }
    #[test]
    fn round_trips_and_bounds() -> Result<()> {
        for pair in [true, false] {
            let (mut p, mut d) = exchange(pair, false, false, false)?;
            assert!(p.seal(&vec![0; MAX_PLAIN + 1]).is_err());
            let message = vec![42; MAX_PLAIN];
            let packet = p.seal(&message)?;
            assert_eq!(d.open(&packet)?, message);
            assert_eq!(p.open(&d.seal(b"ok")?)?, b"ok");
        }
        Ok(())
    }
    #[test]
    fn reject_wrong_context_and_identity() {
        for pair in [true, false] {
            assert!(exchange(pair, true, false, false).is_err());
            assert!(exchange(pair, false, false, true).is_err());
        }
        assert!(exchange(true, false, true, false).is_err());
    }
    #[test]
    fn no_early_data() -> Result<()> {
        let p = Device::generate()?;
        let d = Device::generate()?;
        let mut a = p.start(
            Role::Phone { desktop: d.public },
            Mode::Resume,
            [0; 32],
            "lab",
        )?;
        let mut b = d.start(Role::Desktop, Mode::Resume, [0; 32], "lab")?;
        let mut out = [0; 256];
        let n = a.0.write_message(b"early", &mut out)?;
        assert!(b.receive(&out[..n]).is_err());
        Ok(())
    }
}
