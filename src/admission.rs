//! Desktop-side layout and audience checks. The relay verifies the issuer and current time.
use crate::Result;
use sha2::{Digest, Sha256};

pub struct DesktopPass([u8; 98]);

impl DesktopPass {
    pub fn parse(token: &str, public: &[u8; 32], origin: &str) -> Result<Self> {
        if token.len() != 324
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("Invalid service pass encoding".into());
        }
        let mut body = [0; 98];
        for (i, byte) in body.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&token[2 * i..2 * i + 2], 16)?;
        }
        let issued = u64::from_be_bytes(body[50..58].try_into()?);
        let expires = u64::from_be_bytes(body[58..66].try_into()?);
        if body[..2] != [1, 1]
            || body[18..50] != *public
            || body[66..] != Sha256::digest(origin.as_bytes())[..]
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
        input.extend(self.0);
        input.extend(challenge);
        Ok(input)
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
}
