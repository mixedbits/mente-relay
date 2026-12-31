use menterelay_channel::snapshot;
// Local desktop approval is the explicit choice of a local simulator at launch.
use super::Socket;
use ed25519_dalek::SigningKey;
use menterelay_lab::{Device, Mode, Result, Role, admission::DesktopPass, pairing::Pending};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::Duration,
};
use tungstenite::Message;
use zeroize::Zeroizing;

fn read(ws: &mut Socket, prefix: &[u8]) -> Result<Vec<u8>> {
    let Message::Binary(bytes) = ws.read()? else {
        return Err("Closed".into());
    };
    Ok(bytes
        .strip_prefix(prefix)
        .ok_or("Unexpected control")?
        .to_vec())
}
fn send(ws: &mut Socket, op: u8, id: &[u8], packet: &[u8]) -> Result<()> {
    ws.send(Message::Binary([&[op], id, packet].concat().into()))?;
    Ok(())
}
fn clock(ws: &mut Socket) -> Result<u64> {
    send(ws, 4, &[], &[])?;
    Ok(u64::from_be_bytes(read(ws, &[4])?.as_slice().try_into()?))
}

pub(super) fn preview(
    mut ws: Socket,
    device: Device,
    pass: DesktopPass,
    key: SigningKey,
    origin: &str,
    binding: &str,
    approval: &str,
) -> Result<()> {
    let (learner, script) = match std::env::var("OM_LOCAL_CARD").as_deref() {
        Ok("lessons" | "read-only")
            if binding.len() == 96 && binding.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            (
                u64::from_str_radix(&binding[32..48], 16)?,
                "../open-mente/packages/gateway/scripts/local-mobile.ts",
            )
        }
        Err(std::env::VarError::NotPresent) if binding == "synthetic" => (
            1,
            "../open-mente/packages/gateway/scripts/simulator-class.ts",
        ),
        _ => return Err("Invalid desktop approval".into()),
    };
    let target = std::env::args().nth(3).ok_or("Missing simulator")?;
    let (platform, id) = target.split_once(':').ok_or("Missing simulator ID")?;
    if !matches!(platform, "ios" | "android" | "iphone")
        || id.is_empty()
        || id.starts_with('-')
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("Invalid simulator".into());
    }
    let (mode, mut expected) = approval_for(approval)?;
    let usb = platform == "iphone";
    if usb && mode != "once" {
        return Err("USB requires fresh approval".into());
    }
    let mut invite = pass.invite(&key, &device.public, clock(&mut ws)?)?;
    let room = invite.envelope[196..228].try_into()?;
    let scan: [u8; 16] = invite.envelope[180..196].try_into()?;
    ws.send(Message::Binary(invite.registration().into()))?;
    if !read(&mut ws, &[2])?.is_empty() {
        return Err("Registration failed".into());
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *secret)?;
    let mut command = if usb {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.args(["-I", "tools/local/iphone.py", id]);
        cmd
    } else {
        let mut cmd = Command::new("../open-mente-mobile/scripts/pair-simulator.sh");
        cmd.args([platform, id, mode]);
        cmd
    };
    let mut provision = command
        .stdin(Stdio::piped())
        .stdout(if usb { Stdio::piped() } else { Stdio::null() })
        .spawn()?;
    {
        let mut pipe = provision.stdin.take().ok_or("Missing pipe")?;
        pipe.write_all(&invite.envelope)?;
        pipe.write_all(&device.public)?;
        pipe.write_all(&*secret)?;
    }
    if usb {
        let mut signer = [0; 32];
        provision
            .stdout
            .take()
            .ok_or("Missing USB pipe")?
            .read_exact(&mut signer)?;
        expected = Some(signer);
    } else if !provision.wait()?.success() {
        return Err("Simulator handoff failed".into());
    }
    ws.get_mut()
        .set_read_timeout(Some(Duration::from_secs(12)))?;
    if !invite.claim(&read(&mut ws, &[5])?) {
        return Err("Scan refused".into());
    }
    let mut pair = device.start(
        Role::Desktop,
        Mode::Pair {
            invitation: scan,
            secret: &secret,
        },
        room,
        origin,
    )?;
    let prefix = [&[6u8][..], &scan].concat();
    pair.receive(&read(&mut ws, &prefix)?)?;
    send(&mut ws, 6, &scan, &pair.send()?)?;
    pair.receive(&read(&mut ws, &prefix)?)?;
    let (peer, hash) = pair.pairing_peer()?;
    let mut paired = pair.finish(&peer)?;
    let proof = paired.open(&read(&mut ws, &prefix)?)?;
    let mut record = None;
    Pending::verify(invite, learner, peer, hash, &proof)?.decide(true, learner, &mut record)?;
    let record = record.ok_or("Approval required")?;
    verify_device(expected, record.signing)?;
    send(&mut ws, 8, &[], &record.signing)?;
    if !read(&mut ws, &[8])?.is_empty() {
        return Err("Registration denied".into());
    }
    let grant = Zeroizing::new(record.grant(&pass, &key, clock(&mut ws)?)?);
    send(&mut ws, 6, &scan, &paired.seal(&*grant)?)?;
    let notice = read(&mut ws, &[9])?;
    if notice.len() != 48 || notice[16..] != record.signing {
        return Err("Unexpected device".into());
    }
    let id: [u8; 16] = notice[..16].try_into()?;
    let mut hs = device.start(Role::Desktop, Mode::Resume, room, origin)?;
    let prefix = [&[10u8][..], &id].concat();
    hs.receive(&read(&mut ws, &prefix)?)?;
    send(&mut ws, 10, &id, &hs.send()?)?;
    let mut channel = hs.finish(&record.channel)?;
    record.check_return(learner, &id, &channel.open(&read(&mut ws, &prefix)?)?)?;
    send(&mut ws, 11, &id, &channel.seal(&id)?)?;
    let expected_request: &[u8] = if mode == "once" && !usb {
        b"library-v1"
    } else {
        b"library-saved-v1"
    };
    if channel.open(&read(&mut ws, &[&[16u8][..], &id].concat())?)? != expected_request {
        return Err("Unexpected request".into());
    }
    let mut exporter = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    exporter
        .stdin
        .take()
        .ok_or("Missing desktop binding")?
        .write_all(binding.as_bytes())?;
    let class = exporter.wait_with_output()?;
    if !class.status.success() || class.stdout.is_empty() || class.stdout.len() > snapshot::MAX {
        return Err("Preview unavailable".into());
    }
    send(
        &mut ws,
        16,
        &id,
        &channel.seal(&(class.stdout.len() as u32).to_be_bytes())?,
    )?;
    let ack = [&[18u8][..], &id].concat();
    for (i, chunk) in class.stdout.chunks(snapshot::CHUNK).enumerate() {
        send(&mut ws, 17, &id, &channel.seal(chunk)?)?;
        if read(&mut ws, &ack)? != (i as u32 + 2).to_be_bytes() {
            return Err("Wrong preview credit".into());
        }
    }
    send(&mut ws, 16, &id, &channel.seal(b"done")?)?;
    ws.close(None)?;
    if mode == "remember" {
        // The private launcher pipe receives only the verified public key.
        for byte in record.signing {
            print!("{byte:02x}");
        }
        println!();
    }
    Ok(())
}

fn approval_for(approval: &str) -> Result<(&str, Option<[u8; 32]>)> {
    let result = match approval {
        "once" | "remember" => (approval, None),
        other => {
            let (action, hex) = other.split_once(':').ok_or("Missing device approval")?;
            if !matches!(action, "return" | "wake") || hex.len() != 64 || !hex.is_ascii() {
                return Err("Invalid approval".into());
            }
            let mut bytes = [0u8; 32];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
            }
            (action, Some(bytes))
        }
    };

    Ok(result)
}
fn verify_device(expected: Option<[u8; 32]>, actual: [u8; 32]) -> Result<()> {
    if expected.is_some_and(|saved| saved != actual) {
        return Err("Device approval required".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn return_requires_the_enrolled_signer() {
        for action in ["return", "wake"] {
            let approval = format!("{action}:{}", "0a".repeat(32));
            let (_, key) = approval_for(&approval).unwrap();
            assert!(verify_device(key, [10; 32]).is_ok());
            assert!(verify_device(key, [11; 32]).is_err());
        }
        for invalid in [
            "",
            "return",
            "return:",
            "wake:11",
            "remember:abcd",
            "fallback",
        ] {
            assert!(approval_for(invalid).is_err());
        }
    }
}
