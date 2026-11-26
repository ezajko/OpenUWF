//! Cross-Platform Fleet Discovery (UDP) and Signed Remote Command Client
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use openuwf_protocol::{
    FleetHeartbeatPacket, RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};

const PSK_REQ_AAD: &[u8] = b"OUWF-PSK-AEAD-V1-REQ";
const PSK_RES_AAD: &[u8] = b"OUWF-PSK-AEAD-V1-RES";
const MAX_PSK_FRAME_LEN: usize = 1024 * 1024;
static PSK_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Builds and signs a `SignedCommandEnvelope` matching `KeyedSha256Verifier` on `openuwf-service`.
pub fn build_and_sign_envelope(
    command: RemoteFleetCommand,
    signer_key_id: &str,
    secret_key: &[u8],
    issued_at_utc: u64,
    nonce: u64,
) -> SignedCommandEnvelope {
    let mut env = SignedCommandEnvelope {
        command,
        issued_at_utc,
        nonce,
        signer_key_id: signer_key_id.to_string(),
        signature_hex: String::new(),
    };
    let cmd_bytes = postcard::to_allocvec(&env.command).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(secret_key);
    hasher.update(env.issued_at_utc.to_le_bytes());
    hasher.update(env.nonce.to_le_bytes());
    hasher.update(env.signer_key_id.as_bytes());
    hasher.update(&cmd_bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    env.signature_hex = hex;
    env
}

/// Returns current UNIX epoch timestamp in seconds.
pub fn current_unix_utc() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Listens for `FleetHeartbeatPacket` UDP datagrams and deduplicates by hostname.
pub fn discover_beacons(
    bind_addr: &str,
    multicast_group: Option<&str>,
    listen_ms: u64,
    max_packets: usize,
) -> Result<Vec<FleetHeartbeatPacket>, String> {
    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| format!("Failed to bind UDP discovery socket '{bind_addr}': {e}"))?;

    if let Some(group_str) = multicast_group {
        let trimmed = group_str.trim();
        if !trimmed.is_empty() {
            let mcast_ip: Ipv4Addr = trimmed
                .parse()
                .map_err(|e| format!("Invalid multicast IPv4 address '{trimmed}': {e}"))?;
            socket
                .join_multicast_v4(&mcast_ip, &Ipv4Addr::UNSPECIFIED)
                .map_err(|e| format!("Failed to join multicast group '{trimmed}': {e}"))?;
        }
    }

    let timeout = Duration::from_millis(listen_ms.max(50));
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("Failed to set UDP read timeout: {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut nodes: BTreeMap<String, FleetHeartbeatPacket> = BTreeMap::new();
    let mut buf = [0u8; 8192];
    let mut received = 0usize;

    while Instant::now() < deadline && received < max_packets {
        match socket.recv_from(&mut buf) {
            Ok((len, _peer)) => {
                received += 1;
                if let Ok(pkt) = serde_json::from_slice::<FleetHeartbeatPacket>(&buf[..len]) {
                    let replace = nodes
                        .get(&pkt.hostname)
                        .is_none_or(|prev| pkt.timestamp_utc >= prev.timestamp_utc);
                    if replace {
                        nodes.insert(pkt.hostname.clone(), pkt);
                    }
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) => return Err(format!("UDP receive error: {err}")),
        }
    }

    Ok(nodes.into_values().collect())
}

/// Sends a signed command envelope as newline-delimited JSON over TCP and reads `RemoteCommandResult`.
pub fn send_signed_envelope(
    target_addr: &str,
    envelope: &SignedCommandEnvelope,
    timeout_secs: u64,
) -> Result<RemoteCommandResult, String> {
    let addr: SocketAddr = target_addr
        .parse()
        .map_err(|e| format!("Invalid target socket address '{target_addr}': {e}"))?;
    let timeout = Duration::from_secs(timeout_secs.max(1));

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed to connect to '{target_addr}': {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut payload =
        serde_json::to_vec(envelope).map_err(|e| format!("Failed to serialize envelope: {e}"))?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .map_err(|e| format!("Failed to send command envelope: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush command stream: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read response from '{target_addr}': {e}"))?;

    serde_json::from_str::<RemoteCommandResult>(line.trim())
        .map_err(|e| format!("Invalid RemoteCommandResult JSON: {e}"))
}

/// Parses a 32-byte raw or 64-character hex-encoded pre-shared key.
pub fn parse_psk_key(raw: &[u8]) -> Result<[u8; 32], String> {
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(raw);
        return Ok(key);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| String::from("PSK key must be 32 raw bytes or 64 hex characters"))?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(String::from(
            "PSK key must be 32 raw bytes or 64 hex characters",
        ));
    }
    let mut key = [0u8; 32];
    for (i, slot) in key.iter_mut().enumerate() {
        let hi = text.as_bytes()[i * 2];
        let lo = text.as_bytes()[i * 2 + 1];
        let hex_val = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => 0,
            }
        };
        *slot = (hex_val(hi) << 4) | hex_val(lo);
    }
    Ok(key)
}

fn next_psk_nonce() -> [u8; 12] {
    let seq = PSK_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u32;
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&nanos.to_le_bytes());
    nonce[4..12].copy_from_slice(&seq.to_le_bytes());
    nonce
}

fn write_psk_frame(
    stream: &mut TcpStream,
    psk: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(), String> {
    let cipher = ChaCha20Poly1305::new(psk.into());
    let nonce_bytes = next_psk_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| String::from("ChaCha20-Poly1305 encryption failed"))?;
    let total_len = 12usize + ct.len();
    if total_len > MAX_PSK_FRAME_LEN {
        return Err(String::from("Encrypted PSK frame exceeds maximum size"));
    }
    stream
        .write_all(&(total_len as u32).to_le_bytes())
        .map_err(|e| format!("Failed to write PSK frame length: {e}"))?;
    stream
        .write_all(&nonce_bytes)
        .map_err(|e| format!("Failed to write PSK nonce: {e}"))?;
    stream
        .write_all(&ct)
        .map_err(|e| format!("Failed to write PSK ciphertext: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush PSK stream: {e}"))
}

fn read_psk_frame(stream: &mut TcpStream, psk: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("Failed to read PSK frame length: {e}"))?;
    let total_len = u32::from_le_bytes(len_buf) as usize;
    if !(12 + 16..=MAX_PSK_FRAME_LEN).contains(&total_len) {
        return Err(format!("Invalid PSK frame length: {total_len}"));
    }
    let mut frame = vec![0u8; total_len];
    stream
        .read_exact(&mut frame)
        .map_err(|e| format!("Failed to read PSK frame payload: {e}"))?;
    let (nonce_bytes, ct) = frame.split_at(12);
    let cipher = ChaCha20Poly1305::new(psk.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| String::from("ChaCha20-Poly1305 authentication failed"))
}

/// Sends a signed command envelope encrypted with ChaCha20-Poly1305 (`FleetTransportMode::PskAead`).
pub fn send_signed_envelope_psk(
    target_addr: &str,
    envelope: &SignedCommandEnvelope,
    psk: &[u8; 32],
    timeout_secs: u64,
) -> Result<RemoteCommandResult, String> {
    let addr: SocketAddr = target_addr
        .parse()
        .map_err(|e| format!("Invalid target socket address '{target_addr}': {e}"))?;
    let timeout = Duration::from_secs(timeout_secs.max(1));

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed to connect to '{target_addr}': {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload =
        serde_json::to_vec(envelope).map_err(|e| format!("Failed to serialize envelope: {e}"))?;
    write_psk_frame(&mut stream, psk, PSK_REQ_AAD, &payload)?;
    let reply_bytes = read_psk_frame(&mut stream, psk, PSK_RES_AAD)?;
    serde_json::from_slice::<RemoteCommandResult>(&reply_bytes)
        .map_err(|e| format!("Invalid RemoteCommandResult JSON: {e}"))
}

/// Sends a signed command envelope over mutual TLS 1.3 (`FleetTransportMode::Mtls`).
pub fn send_signed_envelope_mtls(
    target_addr: &str,
    server_name: &str,
    envelope: &SignedCommandEnvelope,
    ca_cert_pem: &[u8],
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<RemoteCommandResult, String> {
    let mut root_store = RootCertStore::empty();
    let mut ca_cursor = std::io::Cursor::new(ca_cert_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse CA PEM: {e}"))?;
    if ca_certs.is_empty() {
        return Err(String::from("CA PEM contains no certificates"));
    }
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| format!("Failed to add CA certificate: {e}"))?;
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure TLS versions: {e}"))?
        .with_root_certificates(root_store);

    let client_cfg = match (client_cert_pem, client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let mut cert_cursor = std::io::Cursor::new(cert_pem);
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Failed to parse client cert PEM: {e}"))?;
            let mut key_cursor = std::io::Cursor::new(key_pem);
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
                .map_err(|e| format!("Failed to parse client key PEM: {e}"))?
                .ok_or_else(|| String::from("Client key PEM contains no private key"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("Failed to configure mTLS client identity: {e}"))?
        }
        _ => builder.with_no_client_auth(),
    };

    let sni: ServerName<'static> = server_name
        .to_string()
        .try_into()
        .map_err(|e| format!("Invalid TLS server name '{server_name}': {e}"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(client_cfg), sni)
        .map_err(|e| format!("Failed to initialize TLS client connection: {e}"))?;

    let addr: SocketAddr = target_addr
        .parse()
        .map_err(|e| format!("Invalid target socket address '{target_addr}': {e}"))?;
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed to connect to '{target_addr}': {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    let mut payload =
        serde_json::to_vec(envelope).map_err(|e| format!("Failed to serialize envelope: {e}"))?;
    payload.push(b'\n');
    tls.write_all(&payload)
        .map_err(|e| format!("Failed to send mTLS command envelope: {e}"))?;
    tls.flush()
        .map_err(|e| format!("Failed to flush mTLS stream: {e}"))?;

    let mut reader = BufReader::new(tls);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read mTLS response from '{target_addr}': {e}"))?;

    serde_json::from_str::<RemoteCommandResult>(line.trim())
        .map_err(|e| format!("Invalid RemoteCommandResult JSON: {e}"))
}
