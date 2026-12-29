//! Synthetic desktop and scan client. Only the disposable public key leaves via stdout.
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
    ws.send(Message::Binary(vec![4].into()))?;
    let Message::Binary(clock) = ws.read()? else {
        return Err("Expected time".into());
    };
    if clock.len() != 9 || clock[0] != 4 {
        return Err("Invalid time".into());
    }
    let channel = menterelay_lab::Device::generate()?;
    let mut invite = pass.invite(
        &key,
        &channel.public,
        u64::from_be_bytes(clock[1..].try_into()?),
    )?;
    ws.send(Message::Binary(invite.registration().into()))?;
    if ws.read()? != Message::Binary(vec![2].into()) {
        return Err("Registration failed".into());
    }
    // In-process scan substitute. The pairing secret and handshake belong to MR06.
    let envelope = Zeroizing::new(invite.envelope);
    let scan = || -> menterelay_lab::Result<_> {
        use std::fmt::Write;
        let mut auth = Zeroizing::new(String::from("Bearer "));
        for byte in envelope.iter() {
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
    let (mut phone, _) = scan()?.map_err(|_| "Scan refused")?;
    if phone.read()? != Message::Binary(vec![5].into()) {
        return Err("Expected pending scan".into());
    }
    let Message::Binary(notice) = ws.read()? else {
        return Err("Missing claim".into());
    };
    if notice.first() != Some(&5) || !invite.claim(&notice[1..]) || invite.claim(&notice[1..]) {
        return Err("Invalid claim".into());
    }
    ws.send(Message::Binary(vec![3].into()))?;
    if ws.read()? != Message::Binary(vec![3].into()) {
        return Err("Cancellation failed".into());
    }
    match scan()? {
        Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response)))
            if response.status() == 403 => {}
        _ => return Err("Expected replay denial".into()),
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
