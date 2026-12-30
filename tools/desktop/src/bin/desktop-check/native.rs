use menterelay_channel::snapshot;
// Local desktop approval is the explicit choice of a local simulator at launch.
use super::Socket;
use ed25519_dalek::SigningKey;
use menterelay_lab::{Device, Mode, Result, Role, admission::DesktopPass, pairing::Pending};
use std::{
    io::Write,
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
    if !matches!(platform, "ios" | "android")
        || id.is_empty()
        || id.starts_with('-')
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("Invalid simulator".into());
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
    let mut provision = Command::new("../open-mente-mobile/scripts/pair-simulator.sh")
        .args([platform, id])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    {
        let mut pipe = provision.stdin.take().ok_or("Missing pipe")?;
        pipe.write_all(&invite.envelope)?;
        pipe.write_all(&device.public)?;
        pipe.write_all(&*secret)?;
    }
    if !provision.wait()?.success() {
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
    if channel.open(&read(&mut ws, &[&[16u8][..], &id].concat())?)? != b"library-v1" {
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
    Ok(())
}
