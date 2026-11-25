//! Cross-Platform Fleet Discovery (UDP) and Signed Remote Command Client
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openuwf_protocol::{
    FleetHeartbeatPacket, RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope,
};
use sha2::{Digest, Sha256};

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
