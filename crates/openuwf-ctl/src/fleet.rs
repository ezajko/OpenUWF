//! Cross-Platform Fleet Discovery (UDP) and Signed Remote Command Client
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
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

const PSK_FRAME_VERSION: u8 = 1;
const MAX_PSK_KEY_ID_LEN: usize = 256;
const PSK_REQ_DOMAIN: &[u8] = b"OUWF-PSK-AEAD-V1-REQ";
const PSK_RES_DOMAIN: &[u8] = b"OUWF-PSK-AEAD-V1-RES";
const CMD_HMAC_DOMAIN: &[u8] = b"OUWF-CMD-HMAC-V1";
const MAX_PSK_FRAME_LEN: usize = 1024 * 1024;

/// Computes standard RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k0 = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k0[..32].copy_from_slice(&digest);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5Cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn build_envelope_hmac_payload(env: &SignedCommandEnvelope) -> Vec<u8> {
    let cmd_bytes = postcard::to_allocvec(&env.command).unwrap_or_default();
    let mut msg = Vec::with_capacity(
        CMD_HMAC_DOMAIN.len() + 8 + 8 + 4 + env.signer_key_id.len() + 4 + cmd_bytes.len(),
    );
    msg.extend_from_slice(CMD_HMAC_DOMAIN);
    msg.extend_from_slice(&env.issued_at_utc.to_le_bytes());
    msg.extend_from_slice(&env.nonce.to_le_bytes());
    msg.extend_from_slice(&(env.signer_key_id.len() as u32).to_le_bytes());
    msg.extend_from_slice(env.signer_key_id.as_bytes());
    msg.extend_from_slice(&(cmd_bytes.len() as u32).to_le_bytes());
    msg.extend_from_slice(&cmd_bytes);
    msg
}

/// Builds and signs a `SignedCommandEnvelope` using RFC 2104 HMAC-SHA256, failing if `secret_key` is empty.
pub fn try_build_and_sign_envelope(
    command: RemoteFleetCommand,
    signer_key_id: &str,
    secret_key: &[u8],
    issued_at_utc: u64,
    nonce: u64,
) -> Result<SignedCommandEnvelope, String> {
    if secret_key.is_empty() {
        return Err(String::from(
            "Fleet signing secret cannot be empty (fail-closed)",
        ));
    }
    Ok(build_and_sign_envelope(
        command,
        signer_key_id,
        secret_key,
        issued_at_utc,
        nonce,
    ))
}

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
    let msg = build_envelope_hmac_payload(&env);
    let digest = hmac_sha256(secret_key, &msg);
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

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(1) as u64;
    let n = reader.take(cap).read_until(b'\n', &mut buf)?;
    if n > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Response line exceeds maximum allowed frame size",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Response line is not valid UTF-8",
        )
    })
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
    let line = read_bounded_line(&mut reader, MAX_PSK_FRAME_LEN)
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

fn random_psk_nonce() -> Result<[u8; 12], String> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("CSPRNG nonce generation failed: {e}"))?;
    Ok(nonce)
}

pub fn build_psk_aad(
    domain: &[u8],
    version: u8,
    signer_key_id: &str,
    issued_at_utc: u64,
) -> Vec<u8> {
    let key_id_bytes = signer_key_id.as_bytes();
    let mut aad = Vec::with_capacity(domain.len() + 1 + 2 + key_id_bytes.len() + 8);
    aad.extend_from_slice(domain);
    aad.push(version);
    aad.extend_from_slice(&(key_id_bytes.len() as u16).to_le_bytes());
    aad.extend_from_slice(key_id_bytes);
    aad.extend_from_slice(&issued_at_utc.to_le_bytes());
    aad
}

fn write_psk_req_frame(
    stream: &mut TcpStream,
    psk: &[u8; 32],
    envelope: &SignedCommandEnvelope,
    plaintext: &[u8],
) -> Result<(), String> {
    let key_id_bytes = envelope.signer_key_id.as_bytes();
    if key_id_bytes.len() > MAX_PSK_KEY_ID_LEN {
        return Err(String::from("signer_key_id exceeds 256 bytes"));
    }
    let aad = build_psk_aad(
        PSK_REQ_DOMAIN,
        PSK_FRAME_VERSION,
        &envelope.signer_key_id,
        envelope.issued_at_utc,
    );
    let cipher = ChaCha20Poly1305::new(psk.into());
    let nonce_bytes = random_psk_nonce()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| String::from("ChaCha20-Poly1305 encryption failed"))?;

    let header_len = 1 + 8 + 2 + key_id_bytes.len();
    let total_len = header_len + 12 + ct.len();
    if total_len > MAX_PSK_FRAME_LEN {
        return Err(String::from("Encrypted PSK frame exceeds maximum size"));
    }

    stream
        .write_all(&(total_len as u32).to_le_bytes())
        .map_err(|e| format!("Failed to write PSK frame length: {e}"))?;
    stream
        .write_all(&[PSK_FRAME_VERSION])
        .map_err(|e| format!("Failed to write PSK frame version: {e}"))?;
    stream
        .write_all(&envelope.issued_at_utc.to_le_bytes())
        .map_err(|e| format!("Failed to write PSK issued_at header: {e}"))?;
    stream
        .write_all(&(key_id_bytes.len() as u16).to_le_bytes())
        .map_err(|e| format!("Failed to write PSK key_id length: {e}"))?;
    stream
        .write_all(key_id_bytes)
        .map_err(|e| format!("Failed to write PSK key_id: {e}"))?;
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

fn read_psk_res_frame(
    stream: &mut TcpStream,
    psk: &[u8; 32],
    signer_key_id: &str,
    issued_at_utc: u64,
) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("Failed to read PSK frame length: {e}"))?;
    let total_len = u32::from_le_bytes(len_buf) as usize;
    if !(1 + 12 + 16..=MAX_PSK_FRAME_LEN).contains(&total_len) {
        return Err(format!("Invalid PSK frame length: {total_len}"));
    }
    let mut frame = vec![0u8; total_len];
    stream
        .read_exact(&mut frame)
        .map_err(|e| format!("Failed to read PSK frame payload: {e}"))?;
    let version = frame[0];
    if version != PSK_FRAME_VERSION {
        return Err(format!("Unsupported PSK frame version: {version}"));
    }
    let (nonce_bytes, ct) = frame[1..].split_at(12);
    let aad = build_psk_aad(PSK_RES_DOMAIN, version, signer_key_id, issued_at_utc);
    let cipher = ChaCha20Poly1305::new(psk.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad: &aad })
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
    write_psk_req_frame(&mut stream, psk, envelope, &payload)?;
    let reply_bytes = read_psk_res_frame(
        &mut stream,
        psk,
        &envelope.signer_key_id,
        envelope.issued_at_utc,
    )?;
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
    let line = read_bounded_line(&mut reader, MAX_PSK_FRAME_LEN)
        .map_err(|e| format!("Failed to read mTLS response from '{target_addr}': {e}"))?;

    serde_json::from_str::<RemoteCommandResult>(line.trim())
        .map_err(|e| format!("Invalid RemoteCommandResult JSON: {e}"))
}
