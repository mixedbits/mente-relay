//! Two simulated devices. Only handshake packets and ciphertext cross the sockets.
use menterelay_lab::{Channel, Device, Mode, Result, Role};
use std::{io::Read, net::TcpStream, time::Duration};
use tungstenite::{Message, WebSocket, client::IntoClientRequest};
use zeroize::Zeroizing;
type Socket = WebSocket<TcpStream>;

fn connect(port: u16, ticket: &str) -> Result<Socket> {
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.set_nodelay(true)?;
    let mut req = format!("ws://127.0.0.1:{port}/").into_client_request()?;
    req.headers_mut()
        .insert("Authorization", format!("Bearer {ticket}").parse()?);
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", "menterelay.lab.v1".parse()?);
    let (ws, _) = tungstenite::client(req, stream).map_err(|_| "Local upgrade failed")?;
    Ok(ws)
}
fn relay(sender: &mut Socket, receiver: &mut Socket, bytes: Vec<u8>) -> Result<Vec<u8>> {
    sender.send(Message::Binary(bytes.into()))?;
    match receiver.read()? {
        Message::Binary(data) => Ok(data.to_vec()),
        _ => Err("Expected a binary message".into()),
    }
}
struct Link {
    phone: Socket,
    desktop: Socket,
    p: Channel,
    d: Channel,
}
impl Link {
    fn establish(
        port: u16,
        tickets: &[&str],
        phone: &Device,
        desktop: &Device,
        room: [u8; 32],
        pair: bool,
    ) -> Result<Self> {
        let mut a = connect(port, tickets[0])?;
        let mut b = connect(port, tickets[1])?;
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *secret)?;
        let mut invitation = [0; 16];
        getrandom::fill(&mut invitation)?;
        let mode = || {
            if pair {
                Mode::Pair {
                    invitation,
                    secret: &secret,
                }
            } else {
                Mode::Resume
            }
        };
        let origin = format!("ws://127.0.0.1:{port}");
        let mut p = phone.start(
            Role::Phone {
                desktop: desktop.public,
            },
            mode(),
            room,
            &origin,
        )?;
        let mut d = desktop.start(Role::Desktop, mode(), room, &origin)?;
        d.receive(&relay(&mut a, &mut b, p.send()?)?)?;
        p.receive(&relay(&mut b, &mut a, d.send()?)?)?;
        if pair {
            d.receive(&relay(&mut a, &mut b, p.send()?)?)?;
        }
        let mut link = Self {
            phone: a,
            desktop: b,
            p: p.finish(&desktop.public)?,
            d: d.finish(&phone.public)?,
        };
        if link.request(b"resume:step-1")? != b"resume:step-1" {
            return Err("Missing resume".into());
        }
        Ok(link)
    }
    fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.d.open(&relay(
            &mut self.phone,
            &mut self.desktop,
            self.p.seal(payload)?,
        )?)
    }
    fn reply(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.p.open(&relay(
            &mut self.desktop,
            &mut self.phone,
            self.d.seal(payload)?,
        )?)
    }
}

#[derive(Default)]
struct Exercise {
    saved: Option<(String, String)>,
    grades: u32,
}
impl Exercise {
    fn submit(&mut self, message: &[u8]) -> Result<String> {
        let answer = std::str::from_utf8(message)?
            .strip_prefix("attempt-1:")
            .ok_or("Unknown operation")?;
        if let Some((previous, receipt)) = &self.saved {
            if previous != answer {
                return Err("Attempt already used".into());
            }
            return Ok(receipt.clone());
        }
        self.grades += 1;
        let grade = if answer == "42" {
            "Correct"
        } else {
            "Try again"
        };
        let receipt = format!("attempt-1: {grade}");
        self.saved = Some((answer.into(), receipt.clone()));
        Ok(receipt)
    }
}
fn main() -> Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let mut lines = input.lines();
    let port = lines.next().ok_or("Use npm run demo")?.parse()?;
    let tickets: Vec<_> = lines.collect();
    if tickets.len() != 4 {
        return Err("Missing test tickets".into());
    }
    let answer = std::env::args()
        .find_map(|s| s.strip_prefix("--answer=").map(str::to_owned))
        .unwrap_or("42".into());
    let mut room = [0; 32];
    getrandom::fill(&mut room)?;
    let phone = Device::generate()?;
    let desktop = Device::generate()?;
    let mut exercise = Exercise::default();
    let mut link = Link::establish(port, &tickets, &phone, &desktop, room, true)?;
    println!("Paired simulated endpoints over loopback (Noise XKpsk3).");
    println!(
        "Phone received: {}",
        String::from_utf8(link.reply(b"What is 6 x 7?")?)?
    );
    println!("Phone submitted: {answer}");
    let request = format!("attempt-1:{answer}");
    let mut receipt = exercise.submit(&link.request(request.as_bytes())?)?;
    if std::env::args().any(|s| s == "--drop-receipt") {
        drop(link);
        println!("Disconnected after grading, before receipt. Reconnecting (Noise IK)...");
        link = Link::establish(port, &tickets[2..], &phone, &desktop, room, false)?;
        receipt = exercise.submit(&link.request(request.as_bytes())?)?;
    }
    println!(
        "Phone received: {}",
        String::from_utf8(link.reply(receipt.as_bytes())?)?
    );
    println!("Desktop grading runs: {}", exercise.grades);
    assert_eq!(exercise.grades, 1);
    Ok(())
}
#[test]
fn retries_are_bound_to_the_answer() -> Result<()> {
    let mut e = Exercise::default();
    assert_eq!(e.submit(b"attempt-1:42")?, e.submit(b"attempt-1:42")?);
    assert!(e.submit(b"attempt-1:41").is_err());
    assert_eq!(e.grades, 1);
    Ok(())
}
