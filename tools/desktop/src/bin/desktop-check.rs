//! Simulated endpoints. The private launcher pipe carries the public key and synthetic UI events.
use ed25519_dalek::{Signer, SigningKey};
use menterelay_lab::admission::DesktopPass;
use std::{
    io::{BufRead, Read, Write},
    net::TcpStream,
    time::Duration,
};
use tungstenite::{Message, client::IntoClientRequest};
use zeroize::Zeroizing;

#[path = "desktop-check/native.rs"]
mod native;
#[path = "desktop-check/returning.rs"]
mod returning;
#[path = "desktop-check/traffic.rs"]
mod traffic;

type Socket = tungstenite::WebSocket<TcpStream>;

fn relay(
    from: &mut Socket,
    to: &mut Socket,
    id: &[u8; 16],
    packet: &[u8],
) -> menterelay_lab::Result<Vec<u8>> {
    relay_packet(from, to, 6, id, packet)
}
fn relay_packet(
    from: &mut Socket,
    to: &mut Socket,
    opcode: u8,
    id: &[u8; 16],
    packet: &[u8],
) -> menterelay_lab::Result<Vec<u8>> {
    let frame = [&[opcode][..], id, packet].concat();
    from.send(Message::Binary(frame.into()))?;
    let Message::Binary(received) = to.read()? else {
        return Err("Interrupted".into());
    };
    if received.len() < 18 || received[0] != opcode || received[1..17] != *id {
        return Err("Pairing cancelled".into());
    }
    Ok(received[17..].to_vec())
}

fn decision(
    input: &mut impl BufRead,
    prompt: &str,
    expected: &str,
) -> menterelay_lab::Result<bool> {
    println!("{prompt}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    input.by_ref().take(32).read_line(&mut answer)?;
    Ok(answer.trim() == expected)
}

fn check_replaced(socket: &mut Socket) -> menterelay_lab::Result<()> {
    match socket.read()? {
        Message::Close(Some(frame)) if u16::from(frame.code) == 4004 => Ok(()),
        _ => Err("Missing replacement close".into()),
    }
}

fn run() -> menterelay_lab::Result<()> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)?;
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key().to_bytes();
    for b in public {
        print!("{b:02x}");
    }
    println!();
    std::io::stdout().flush()?;
    let mut input = Zeroizing::new(String::new());
    let mut stdin = std::io::stdin().lock();
    for _ in 0..2 {
        stdin.by_ref().take(512).read_line(&mut input)?;
    }
    let mode_arg = std::env::args().nth(1);
    let handoff = mode_arg.as_deref() == Some("--handoff");
    let conflict = mode_arg.as_deref() == Some("--test-conflict");
    let lesson = conflict || mode_arg.as_deref() == Some("--lesson");
    let measure = mode_arg.as_deref() == Some("--traffic");
    let returning = measure || lesson || handoff || mode_arg.as_deref() == Some("--return");
    let pairing = returning || mode_arg.as_deref() == Some("--pair");
    let mut lines = input.lines();
    let port: u16 = lines.next().ok_or("Missing port")?.parse()?;
    let token = lines.next().ok_or("Missing pass")?;
    let address = format!("ws://127.0.0.1:{port}");
    let origin = if std::env::args().any(|arg| arg == "--worker") {
        "wss://relay.invalid".to_owned()
    } else {
        address.clone()
    };
    let pass = DesktopPass::parse(token, &public, &origin)?;
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut req = address.as_str().into_client_request()?;
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse()?);
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", "menterelay.v1".parse()?);
    let (mut ws, _) = tungstenite::client(req, stream).map_err(|_| "Upgrade denied")?;
    let Message::Binary(challenge) = ws.read()? else {
        return Err("Expected challenge".into());
    };
    let signed = pass.proof_input(&challenge)?;
    ws.send(Message::Binary(
        key.sign(&signed).to_bytes().to_vec().into(),
    ))?;
    if ws.read()? != Message::Binary(vec![1].into()) {
        return Err("Rejected".into());
    }
    let channel = menterelay_lab::Device::generate()?;
    if mode_arg.as_deref() == Some("--native") {
        let mut binding = Zeroizing::new(String::new());
        stdin.by_ref().take(100).read_line(&mut binding)?;
        let mut approval = String::new();
        stdin.by_ref().take(72).read_line(&mut approval)?;
        return native::preview(
            ws,
            channel,
            pass,
            key,
            &origin,
            binding.trim(),
            approval.trim(),
        );
    }
    const LEARNER: u64 = 1;
    let mut session = returning::Session {
        learner: LEARNER,
        active: None,
        link: None,
    };
    // A socket is disposable. Keep both endpoint identities through failed handoffs.
    struct LivePhone<'a> {
        socket: Socket,
        saved: returning::SavedPhone<'a>,
        record: menterelay_lab::pairing::Record,
    }
    let mut current: Option<LivePhone> = None;
    loop {
        ws.send(Message::Binary(vec![4].into()))?;
        let Message::Binary(clock) = ws.read()? else {
            return Err("Expected time".into());
        };
        if clock.len() != 9 || clock[0] != 4 {
            return Err("Invalid time".into());
        }

        let mut invite = pass.invite(
            &key,
            &channel.public,
            u64::from_be_bytes(clock[1..].try_into()?),
        )?;
        ws.send(Message::Binary(invite.registration().into()))?;
        if ws.read()? != Message::Binary(vec![2].into()) {
            return Err("Registration failed".into());
        }
        // In-process stand-in for the QR. Neither the secret nor channel key enters the scan header.
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *secret)?;
        invite.check_channel(&channel.public)?;
        let envelope = Zeroizing::new(invite.envelope);
        let connect = |credential: &[u8]| -> menterelay_lab::Result<_> {
            use std::fmt::Write;
            let mut auth = Zeroizing::new(String::from("Bearer "));
            for byte in credential {
                write!(auth, "{byte:02x}")?;
            }
            let mut request = format!("ws://127.0.0.1:{port}").into_client_request()?;
            request.headers_mut().insert("Authorization", auth.parse()?);
            request
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", "menterelay.v1".parse()?);
            let stream = TcpStream::connect(("127.0.0.1", port))?;
            stream.set_read_timeout(Some(Duration::from_secs(4)))?;
            Ok(tungstenite::client(request, stream))
        };
        let (mut phone, _) = connect(&envelope[..])?.map_err(|_| "Scan refused")?;
        if phone.read()? != Message::Binary(vec![5].into()) {
            return Err("Expected pending scan".into());
        }
        let Message::Binary(notice) = ws.read()? else {
            return Err("Missing claim".into());
        };
        if notice.first() != Some(&5) || !invite.claim(&notice[1..]) {
            return Err("Invalid claim".into());
        }
        if pairing {
            use ed25519_dalek::Signature;
            use menterelay_lab::{
                Device, Mode, Role,
                pairing::{Pending, confirmation},
            };

            let id = invite.envelope[180..196].try_into()?;
            let room = invite.envelope[196..228].try_into()?;
            let mode = || Mode::Pair {
                invitation: id,
                secret: &secret,
            };
            let mobile = Device::generate()?;
            let mut a = mobile.start(
                Role::Phone {
                    desktop: channel.public,
                },
                mode(),
                room,
                &origin,
            )?;
            let mut b = channel.start(Role::Desktop, mode(), room, &origin)?;
            b.receive(&relay(&mut phone, &mut ws, &id, &a.send()?)?)?;
            a.receive(&relay(&mut ws, &mut phone, &id, &b.send()?)?)?;
            b.receive(&relay(&mut phone, &mut ws, &id, &a.send()?)?)?;
            let (_, phone_hash) = a.pairing_peer()?;
            let (peer, desktop_hash) = b.pairing_peer()?;
            let mut handset = a.finish(&channel.public)?;
            let mut desktop = b.finish(&peer)?;
            let mut signing_seed = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *signing_seed)?;
            let signing = SigningKey::from_bytes(&signing_seed);
            let sealed = handset.seal(&confirmation(&phone_hash, &mobile.public, &signing))?;
            let proof = desktop.open(&relay(&mut phone, &mut ws, &id, &sealed)?)?;
            let pending = Pending::verify(invite, LEARNER, peer, desktop_hash, &proof)?;
            let approved = decision(&mut stdin, "confirm", "approve")?;
            // Read pending interruptions before saving the local record.
            ws.send(Message::Binary(vec![4].into()))?;
            let Message::Binary(now) = ws.read()? else {
                return Err("Interrupted".into());
            };
            if now.len() != 9 || now[0] != 4 {
                return Err("Cancelled".into());
            }
            let mut store = None;
            if pending.decide(approved, LEARNER, &mut store).is_err() {
                ws.send(Message::Binary(vec![3].into()))?;
                println!("declined");
                return Ok(());
            }
            let record = store.as_ref().ok_or("Missing approval")?;
            let grant = record.grant(&pass, &key, u64::from_be_bytes(now[1..].try_into()?))?;
            let packet = desktop.seal(&grant)?;
            let received = handset.open(&relay(&mut ws, &mut phone, &id, &packet)?)?;
            if received.len() != 372
                || received[..162] != envelope[..162]
                || received[162..164] != [1, 3]
                || received[164..180] != envelope[164..180]
                || received[196..260] != envelope[196..260]
                || received[260..292] != signing.verifying_key().to_bytes()
            {
                return Err("Unexpected grant".into());
            }
            let signed = [
                b"menterelay/v1/phone-pass\0".as_slice(),
                &received[162..308],
            ]
            .concat();
            key.verifying_key()
                .verify_strict(&signed, &Signature::from_slice(&received[308..])?)?;
            if returning {
                drop(phone);
                let register = if current.is_some() { 15u8 } else { 8 };
                ws.send(Message::Binary(
                    [&[register][..], &record.signing].concat().into(),
                ))?;
                if ws.read()? != Message::Binary(vec![register].into()) {
                    return Err("Registration failed".into());
                }
                // The verified grant above and the original pairing identity stay on the phone.
                let saved = returning::SavedPhone {
                    device: mobile,
                    signing,
                    grant: Zeroizing::new(received.as_slice().try_into()?),
                    desktop: channel.public,
                    origin: &origin,
                    room,
                };
                let (mut reconnect, _) = connect(&received)?.map_err(|_| "Return refused")?;
                let accepted = saved.resume(
                    &mut reconnect,
                    &mut ws,
                    &channel,
                    record,
                    &mut session,
                    &mut stdin,
                )?;
                if let Some(mut original) = current.take() {
                    if accepted {
                        check_replaced(&mut original.socket)?;
                        println!("switched");
                    } else {
                        original.socket.send(Message::Ping(vec![1].into()))?;
                        if original.socket.read()? != Message::Pong(vec![1].into()) {
                            return Err("Original disconnected".into());
                        }
                        // The first phone must still be able to use its saved identity.
                        let (mut retry, _) =
                            connect(&original.saved.grant[..])?.map_err(|_| "Retry refused")?;
                        if !original.saved.resume(
                            &mut retry,
                            &mut ws,
                            &channel,
                            &original.record,
                            &mut session,
                            &mut stdin,
                        )? {
                            return Err("Could not reuse original credentials".into());
                        }
                        check_replaced(&mut original.socket)?;
                        println!("kept");
                    }
                    return Ok(());
                }
                if !accepted {
                    return Err("Initial return refused".into());
                }
                if measure {
                    return traffic::measure(
                        session.link.as_mut().ok_or("Missing session")?,
                        &mut ws,
                        &mut reconnect,
                    );
                }
                if lesson {
                    use menterelay_lab::exercise::{Exercise, QUESTION};
                    let mut exercise = Exercise::default();
                    let question = session.deliver(record, &mut ws, &mut reconnect, QUESTION)?;
                    if question != QUESTION {
                        return Err("Question mismatch".into());
                    }
                    println!("{}", std::str::from_utf8(&question)?);
                    std::io::stdout().flush()?;
                    let mut answer = String::new();
                    stdin.by_ref().take(8).read_line(&mut answer)?;
                    let request = format!("attempt-1:{}", answer.trim());
                    let original = exercise.submit(&session.submit(
                        record,
                        &mut reconnect,
                        &mut ws,
                        request.as_bytes(),
                    )?)?;
                    // Cut the phone connection before any receipt is sent.
                    drop(reconnect);
                    session.link = None;
                    println!("disconnected");
                    let (mut retry, _) = connect(&saved.grant[..])?.map_err(|_| "Retry refused")?;
                    if !saved.resume(
                        &mut retry,
                        &mut ws,
                        &channel,
                        record,
                        &mut session,
                        &mut stdin,
                    )? {
                        return Err("Retry failed".into());
                    }
                    if conflict {
                        let changed =
                            session.submit(record, &mut retry, &mut ws, b"attempt-1:41")?;
                        if exercise.submit(&changed).is_ok() {
                            return Err("Changed retry accepted".into());
                        }
                    }
                    let receipt = exercise.submit(&session.submit(
                        record,
                        &mut retry,
                        &mut ws,
                        request.as_bytes(),
                    )?)?;
                    let recovered =
                        session.deliver(record, &mut ws, &mut retry, receipt.as_bytes())?;
                    if recovered != original.as_bytes() || exercise.grades != 1 {
                        return Err("Receipt recovery failed".into());
                    }
                    match recovered.as_slice() {
                        b"attempt-1: Correct" => println!("correct"),
                        b"attempt-1: Try again" => println!("incorrect"),
                        _ => return Err("Unexpected receipt".into()),
                    }
                    println!("grades {}", exercise.grades);
                    return Ok(());
                }
                if handoff {
                    let (mut retry, _) = connect(&received)?.map_err(|_| "Retry refused")?;
                    if !saved.resume(
                        &mut retry,
                        &mut ws,
                        &channel,
                        record,
                        &mut session,
                        &mut stdin,
                    )? {
                        return Err("Reconnect refused".into());
                    }
                    check_replaced(&mut reconnect)?;
                    current = Some(LivePhone {
                        socket: retry,
                        saved,
                        record: store.take().ok_or("Missing record")?,
                    });
                    continue;
                }
                println!("returned");
                return Ok(());
            }
            println!("paired");
            return Ok(());
        }
        ws.send(Message::Binary(vec![3].into()))?;
        if ws.read()? != Message::Binary(vec![3].into()) {
            return Err("Cancellation failed".into());
        }
        match connect(&envelope[..])? {
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response)))
                if response.status() == 403 => {}
            _ => return Err("Expected replay denial".into()),
        }
        ws.close(None)?;
        return Ok(());
    }
}
fn main() {
    if run().is_err() {
        eprintln!("Desktop admission failed");
        std::process::exit(1);
    }
}
