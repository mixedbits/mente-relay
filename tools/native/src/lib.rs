//! Local simulator scan and authenticated return. The host owns credential storage.
#![cfg(unix)]
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use menterelay_channel::snapshot;
use menterelay_channel::{Device, Mode, Result, Role, pairing::confirmation};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::CertificateDer,
};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    io::Read,
    net::TcpStream,
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket, client::IntoClientRequest};
use zeroize::Zeroizing;
const ORIGIN: &str = "wss://relay.invalid";
type Socket = WebSocket<StreamOwned<ClientConnection, TcpStream>>;

fn pinned(cert: &[u8], wake: bool) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec()))?;
    #[expect(
        deprecated,
        reason = "Ring is used only for disposable loopback simulator TLS"
    )]
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    if wake {
        config.alpn_protocols = vec![if cfg!(target_os = "android") {
            b"mr17-android".to_vec()
        } else {
            b"mr17-ios".to_vec()
        }];
    }
    let mut tls = ClientConnection::new(Arc::new(config), "127.0.0.1".try_into()?)?;
    let timeout = Duration::from_secs(6);
    #[cfg(all(target_os = "ios", not(target_abi = "sim")))]
    let mut tcp = usb::next()?;
    #[cfg(not(all(target_os = "ios", not(target_abi = "sim"))))]
    let mut tcp = TcpStream::connect_timeout(&"127.0.0.1:8787".parse()?, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp)?;
    }
    if tls
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref())
        != Some(cert)
    {
        return Err("Wrong local certificate".into());
    }
    Ok(StreamOwned::new(tls, tcp))
}

fn connect(cert: &[u8], token: &[u8]) -> Result<Socket> {
    let stream = pinned(cert, false)?;
    let mut request = "wss://127.0.0.1:8787/".into_client_request()?;
    let mut auth = Zeroizing::new(String::from("Bearer "));
    for b in token {
        write!(auth, "{b:02x}")?;
    }
    request.headers_mut().insert("Authorization", auth.parse()?);
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "menterelay.v1".parse()?);
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(16384))
        .max_frame_size(Some(16384));
    let (socket, reply) = tungstenite::client::client_with_config(request, stream, Some(config))
        .map_err(|_| "Admission denied")?;
    if reply
        .headers()
        .get("Sec-WebSocket-Protocol")
        .is_none_or(|p| p != "menterelay.v1")
    {
        return Err("Protocol mismatch".into());
    }
    Ok(socket)
}

fn receive(s: &mut Socket, prefix: &[u8]) -> Result<Vec<u8>> {
    let Message::Binary(bytes) = s.read()? else {
        return Err("Expected binary".into());
    };
    Ok(bytes.strip_prefix(prefix).ok_or("Wrong frame")?.to_vec())
}
fn send(s: &mut Socket, op: u8, id: &[u8], data: &[u8]) -> Result<()> {
    s.send(Message::Binary([&[op], id, data].concat().into()))?;
    Ok(())
}
fn verify(envelope: &[u8], role: u8, channel: &[u8; 32]) -> Result<()> {
    if envelope.len() != 372
        || envelope[..2] != [1, 1]
        || envelope[162..164] != [1, role]
        || envelope[2..18] != envelope[164..180]
        || envelope[66..98] != Sha256::digest(ORIGIN)[..]
        || envelope[228..260] != envelope[66..98]
        || envelope[196..228] != Sha256::digest(&envelope[18..50])[..]
        || envelope[260..292] != *channel
    {
        return Err("Invalid context".into());
    }
    let label: &[u8] = match role {
        2 => b"menterelay/v1/invitation\0",
        3 => b"menterelay/v1/phone-pass\0",
        _ => return Err("Wrong role".into()),
    };
    let key = VerifyingKey::from_bytes(envelope[18..50].try_into()?)?;
    key.verify_strict(
        &[label, &envelope[162..308]].concat(),
        &Signature::from_slice(&envelope[308..])?,
    )?;
    Ok(())
}
fn fetch(dir: &Path, credential: &[u8]) -> Result<Vec<u8>> {
    let path = dir.join("simulator.pipe");
    if !credential.is_empty() && credential.len() != 32 {
        return Err("Invalid credential".into());
    }
    if !path.exists() && !credential.is_empty() {
        let cert = std::fs::read(dir.join("simulator.der"))?;
        let mut wake = pinned(&cert, true)?;
        let mut accepted = [0u8];
        wake.read_exact(&mut accepted)?;
        if accepted != [1] {
            return Err("Desktop unavailable".into());
        }
        let started = Instant::now();
        while !path.exists() {
            if started.elapsed() > Duration::from_secs(8) {
                return Err("Desktop unavailable".into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    let mut pipe = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(&path)?;
    if !pipe.metadata()?.file_type().is_fifo() {
        return Err("Wrong provisioning source".into());
    }
    let mut scan = Zeroizing::new([0u8; 436]);
    let start = Instant::now();
    let mut offset = 0;
    while offset < scan.len() {
        if start.elapsed() > Duration::from_secs(10) {
            return Err("Scan expired".into());
        }
        match pipe.read(&mut scan[offset..]) {
            Ok(0) => (),
            Ok(n) => {
                offset += n;
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e.into()),
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    drop(pipe);
    std::fs::remove_file(path)?;
    let cert = std::fs::read(dir.join("simulator.der"))?;
    exchange(scan, cert, credential)
}
fn exchange(scan: Zeroizing<[u8; 436]>, cert: Vec<u8>, credential: &[u8]) -> Result<Vec<u8>> {
    let invite = &scan[..372];
    let desktop: [u8; 32] = scan[372..404].try_into()?;
    verify(invite, 2, &Sha256::digest(desktop).into())?;
    let room = invite[196..228].try_into()?;
    let id = &invite[180..196];
    let device = Device::generate()?;
    let mut seed = Zeroizing::new([0u8; 32]);
    if credential.is_empty() {
        getrandom::fill(&mut *seed)?;
    } else {
        seed.copy_from_slice(credential);
    }
    let key = SigningKey::from_bytes(&seed);
    let mut ws = connect(&cert, invite)?;
    if !receive(&mut ws, &[5])?.is_empty() {
        return Err("Bad scan".into());
    }
    let mut pair = device.start(
        Role::Phone { desktop },
        Mode::Pair {
            invitation: id.try_into()?,
            secret: scan[404..].try_into()?,
        },
        room,
        ORIGIN,
    )?;
    send(&mut ws, 6, id, &pair.send()?)?;
    let prefix = [&[6u8][..], id].concat();
    pair.receive(&receive(&mut ws, &prefix)?)?;
    send(&mut ws, 6, id, &pair.send()?)?;
    let (_, hash) = pair.pairing_peer()?;
    let mut paired = pair.finish(&desktop)?;
    send(
        &mut ws,
        6,
        id,
        &paired.seal(&confirmation(&hash, &device.public, &key))?,
    )?;
    let grant = Zeroizing::new(paired.open(&receive(&mut ws, &prefix)?)?);
    verify(&grant, 3, key.verifying_key().as_bytes())?;
    if grant[..162] != invite[..162] {
        return Err("Parent mismatch".into());
    }
    drop(ws);
    let mut ws = connect(&cert, &grant)?;
    let nonce = receive(&mut ws, &[])?;
    if nonce.len() != 32 {
        return Err("Wrong nonce".into());
    }
    let challenge = [
        b"menterelay/v1/phone-proof\0".as_slice(),
        &grant[162..308],
        &nonce,
    ]
    .concat();
    ws.send(Message::Binary(
        key.sign(&challenge).to_bytes().to_vec().into(),
    ))?;
    let id: [u8; 16] = receive(&mut ws, &[9])?.as_slice().try_into()?;
    let mut hs = device.start(Role::Phone { desktop }, Mode::Resume, room, ORIGIN)?;
    send(&mut ws, 10, &id, &hs.send()?)?;
    hs.receive(&receive(&mut ws, &[&[10u8][..], &id].concat())?)?;
    let mut channel = hs.finish(&desktop)?;
    send(
        &mut ws,
        10,
        &id,
        &channel.seal(&[id.as_slice(), key.verifying_key().as_bytes()].concat())?,
    )?;
    if channel.open(&receive(&mut ws, &[&[11u8][..], &id].concat())?)? != id {
        return Err("Return rejected".into());
    }
    let request: &[u8] = if credential.is_empty() {
        b"library-v1"
    } else {
        b"library-saved-v1"
    };
    send(&mut ws, 16, &id, &channel.seal(request)?)?;
    let control = [&[16u8][..], &id].concat();
    let bulk = [&[17u8][..], &id].concat();
    let size = snapshot::length(&channel.open(&receive(&mut ws, &control)?)?)?;
    let mut json = Vec::with_capacity(size);
    for i in 0..size.div_ceil(snapshot::CHUNK) {
        let part = channel.open(&receive(&mut ws, &bulk)?)?;
        snapshot::append(&mut json, size, &part)?;
        send(&mut ws, 18, &id, &(i as u32 + 2).to_be_bytes())?;
    }
    if channel.open(&receive(&mut ws, &control)?)? != b"done" {
        return Err("Incomplete snapshot".into());
    }
    Ok(json)
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_mixedbits_openmente_mobile_NativeRelay_library(
    mut env: jni::JNIEnv,
    _: jni::objects::JObject,
    directory: jni::objects::JString,
    credential: jni::objects::JByteArray,
) -> jni::sys::jbyteArray {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let path: String = env.get_string(&directory).ok()?.into();
        let seed = Zeroizing::new(env.convert_byte_array(credential).ok()?);
        let bytes = fetch(Path::new(&path), &seed).ok()?;
        Some(env.byte_array_from_slice(&bytes).ok()?.into_raw())
    }))
    .ok()
    .flatten()
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// The credential must be empty or point to 32 readable bytes.
/// The caller supplies a valid NUL-terminated cache path and a writable capacity-byte output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn om_simulator_snapshot(
    directory: *const libc::c_char,
    output: *mut u8,
    capacity: usize,
    credential: *const u8,
    credential_len: usize,
) -> usize {
    if directory.is_null() || output.is_null() {
        return 0;
    }
    std::panic::catch_unwind(|| {
        let path = unsafe { std::ffi::CStr::from_ptr(directory) }
            .to_str()
            .ok()?;
        let seed = if credential_len == 0 {
            &[][..]
        } else if !credential.is_null() && credential_len == 32 {
            unsafe { std::slice::from_raw_parts(credential, credential_len) }
        } else {
            return None;
        };
        let data = fetch(Path::new(path), seed).ok()?;
        if data.len() > capacity {
            return None;
        }
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len()) };
        Some(data.len())
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_binds_context_and_signature() {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).unwrap();
        let signer = SigningKey::from_bytes(&seed);
        let mut bytes = [0u8; 372];
        bytes[..2].copy_from_slice(&[1, 1]);
        bytes[18..50].copy_from_slice(signer.verifying_key().as_bytes());
        bytes[66..98].copy_from_slice(&Sha256::digest(ORIGIN));
        bytes[162..164].copy_from_slice(&[1, 2]);
        bytes[196..228].copy_from_slice(&Sha256::digest(signer.verifying_key().as_bytes()));
        bytes[228..260].copy_from_slice(&Sha256::digest(ORIGIN));
        let channel = Device::generate().unwrap().public;
        bytes[260..292].copy_from_slice(&channel);
        let sig =
            signer.sign(&[b"menterelay/v1/invitation\0".as_slice(), &bytes[162..308]].concat());
        bytes[308..].copy_from_slice(&sig.to_bytes());
        verify(&bytes, 2, &channel).unwrap();
        assert!(verify(&bytes, 3, &channel).is_err());
        assert!(verify(&bytes, 2, &[0; 32]).is_err());
        assert!(verify(&bytes[..371], 2, &channel).is_err());
        for offset in [2, 66, 180, 308] {
            let mut altered = bytes;
            altered[offset] ^= 1;
            assert!(verify(&altered, 2, &channel).is_err());
        }
    }

    #[test]
    fn no_file_based_pairing() {
        let dir = std::env::temp_dir().join(format!("relay-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("simulator.pipe");
        std::fs::write(&path, []).unwrap();
        assert_eq!(
            fetch(&dir, &[]).unwrap_err().to_string(),
            "Wrong provisioning source"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

#[cfg(all(target_os = "ios", not(target_abi = "sim")))]
mod usb {
    use super::*;
    use std::{net::TcpListener, sync::OnceLock};
    static LISTENER: OnceLock<TcpListener> = OnceLock::new();
    static CERT: OnceLock<Vec<u8>> = OnceLock::new();

    fn accept(timeout: Duration) -> Result<TcpStream> {
        let listener = LISTENER.get().ok_or("USB not started")?;
        let start = Instant::now();
        while start.elapsed() < timeout {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false)?;
                    socket.set_read_timeout(Some(Duration::from_secs(6)))?;
                    return Ok(socket);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err("USB unavailable".into())
    }

    /// # Safety
    /// The certificate spans len readable bytes, seed spans 32 readable bytes
    /// and output spans capacity writable bytes. Called once per debug launch.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn om_usb_snapshot(
        cert: *const u8,
        len: usize,
        seed: *const u8,
        output: *mut u8,
        capacity: usize,
    ) -> usize {
        if cert.is_null() || seed.is_null() || output.is_null() || !(1..=4096).contains(&len) {
            return 0;
        }
        std::panic::catch_unwind(|| -> Option<usize> {
            let der = unsafe { std::slice::from_raw_parts(cert, len) }.to_vec();
            let credential = unsafe { std::slice::from_raw_parts(seed, 32) };
            let listener = TcpListener::bind("127.0.0.1:28787").ok()?;
            listener.set_nonblocking(true).ok()?;
            LISTENER.set(listener).ok()?;
            CERT.set(der.clone()).ok()?;
            let mut scan = Zeroizing::new([0u8; 436]);
            let mut socket = accept(Duration::from_secs(12)).ok()?;
            socket.read_exact(&mut *scan).ok()?;
            // Reuse the scan socket for the first pinned connection.
            FIRST.set(std::sync::Mutex::new(Some(socket))).ok()?;
            let data = exchange(scan, der, credential).ok()?;
            if data.len() > capacity {
                return None;
            }
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len()) };
            Some(data.len())
        })
        .ok()
        .flatten()
        .unwrap_or(0)
    }
    static FIRST: OnceLock<std::sync::Mutex<Option<TcpStream>>> = OnceLock::new();
    pub(super) fn next() -> Result<TcpStream> {
        if let Some(socket) = FIRST.get().and_then(|m| m.lock().ok()?.take()) {
            return Ok(socket);
        }
        accept(Duration::from_secs(4))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn om_usb_active() -> bool {
        let Some(cert) = CERT.get() else { return false };
        let mut status = [0];
        pinned(cert, true)
            .and_then(|mut stream| Ok(stream.read_exact(&mut status)?))
            .is_ok()
            && status == [1]
    }
}
