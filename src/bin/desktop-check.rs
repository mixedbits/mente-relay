//! Local desktop client. The parent receives only the disposable public key.
use ed25519_dalek::{Signer, SigningKey};
use menterelay_lab::admission::DesktopPass;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};
use tungstenite::{Message, client::IntoClientRequest};
use zeroize::Zeroizing;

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
    std::io::stdin().take(512).read_to_string(&mut input)?;
    let mut lines = input.lines();
    let port: u16 = lines.next().ok_or("Missing port")?.parse()?;
    let token = lines.next().ok_or("Missing pass")?;
    let origin = format!("ws://127.0.0.1:{port}");
    let pass = DesktopPass::parse(token, &public, &origin)?;
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut req = origin.into_client_request()?;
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
    ws.close(None)?;
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Desktop admission failed");
        std::process::exit(1);
    }
}
