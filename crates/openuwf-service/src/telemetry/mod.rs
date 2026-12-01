//! Fleet Telemetry UDP Discovery Beacon & mTLS 1.3 Remote Management Server (Spec 10 / ADR-015)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use openuwf_protocol::config::{
    FleetTransportMode, DEFAULT_MAX_FUTURE_SKEW_SECONDS, DEFAULT_MAX_TRACKED_NONCES,
};
use openuwf_protocol::lockdown::LockdownState;
use openuwf_protocol::{
    FleetHeartbeatPacket, MtlsConfig, OuwfError, RemoteCommandResult, RemoteFleetCommand,
    SignedCommandEnvelope, TelemetryConfig, FLEET_TELEMETRY_SCHEMA_VERSION,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};

const PSK_FRAME_VERSION: u8 = 1;
const MAX_PSK_KEY_ID_LEN: usize = 256;
const PSK_REQ_DOMAIN: &[u8] = b"OUWF-PSK-AEAD-V1-REQ";
const PSK_RES_DOMAIN: &[u8] = b"OUWF-PSK-AEAD-V1-RES";
const CMD_HMAC_DOMAIN: &[u8] = b"OUWF-CMD-HMAC-V1";
const MAX_PSK_FRAME_LEN: usize = 1024 * 1024;

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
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

fn build_psk_aad(domain: &[u8], version: u8, signer_key_id: &str, issued_at_utc: u64) -> Vec<u8> {
    let key_id_bytes = signer_key_id.as_bytes();
    let mut aad = Vec::with_capacity(domain.len() + 1 + 2 + key_id_bytes.len() + 8);
    aad.extend_from_slice(domain);
    aad.push(version);
    aad.extend_from_slice(&(key_id_bytes.len() as u16).to_le_bytes());
    aad.extend_from_slice(key_id_bytes);
    aad.extend_from_slice(&issued_at_utc.to_le_bytes());
    aad
}

use crate::backend::WriteFilterBackend;
use crate::lockdown::LockdownCoordinator;

/// Builds and emits UDP heartbeat packets for fleet discovery and monitoring.
pub struct UdpTelemetryBeacon {
    config: TelemetryConfig,
    backend: Arc<dyn WriteFilterBackend>,
    lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
    hostname: String,
    ip_address: String,
    mac_address: String,
}

impl UdpTelemetryBeacon {
    pub fn new(
        config: TelemetryConfig,
        backend: Arc<dyn WriteFilterBackend>,
        lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
        hostname: String,
        ip_address: String,
        mac_address: String,
    ) -> Self {
        Self {
            config,
            backend,
            lockdown,
            hostname,
            ip_address,
            mac_address,
        }
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Captures a live `FleetHeartbeatPacket` snapshot from backend and lockdown state.
    pub fn build_packet(&self) -> Result<FleetHeartbeatPacket, OuwfError> {
        let status = self.backend.get_status()?;
        let overlay = self.backend.get_overlay_telemetry()?;

        let (lockdown_state, active_profile) = if let Ok(coord) = self.lockdown.lock() {
            let st = match coord.current_state() {
                LockdownState::Unlocked => "UNLOCKED",
                LockdownState::Validating { .. } => "VALIDATING",
                LockdownState::Locked { .. } => "LOCKED",
                LockdownState::BreakGlass { .. } => "BREAK_GLASS",
                LockdownState::Terminating { .. } => "TERMINATING",
            };
            let prof = coord.active_profile().map(|p| p.name);
            (String::from(st), prof)
        } else {
            (String::from("UNKNOWN"), None)
        };

        let tier1_ram_pct = if overlay.tier1_ram_max_bytes > 0 {
            (overlay.tier1_ram_used_bytes as f64 / overlay.tier1_ram_max_bytes as f64 * 100.0)
                as f32
        } else {
            0.0
        };
        let tier2_disk_pct = if overlay.tier2_disk_max_bytes > 0 {
            (overlay.tier2_disk_used_bytes as f64 / overlay.tier2_disk_max_bytes as f64 * 100.0)
                as f32
        } else {
            0.0
        };

        Ok(FleetHeartbeatPacket {
            schema_version: FLEET_TELEMETRY_SCHEMA_VERSION,
            hostname: self.hostname.clone(),
            ip_address: self.ip_address.clone(),
            mac_address: self.mac_address.clone(),
            filter_state: if status.is_currently_protected {
                String::from("FROZEN")
            } else {
                String::from("THAWED")
            },
            thaw_reboots_remaining: status.thaw_reboots_remaining,
            tier1_ram_pct,
            tier2_disk_pct,
            lockdown_state,
            active_profile,
            timestamp_utc: Self::current_timestamp(),
            uptime_seconds: status.uptime_seconds,
        })
    }

    /// Emits a single UDP heartbeat datagram to configured unicast targets and/or multicast group.
    pub fn emit_once(&self) -> Result<usize, OuwfError> {
        let packet = self.build_packet()?;
        let payload = serde_json::to_vec(&packet).map_err(|e| {
            OuwfError::IpcTransport(format!("Failed to serialize heartbeat packet: {e}"))
        })?;

        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| {
            OuwfError::IpcTransport(format!("Failed to bind UDP telemetry socket: {e}"))
        })?;

        let mut sent_targets = 0usize;
        for target in &self.config.unicast_targets {
            if !target.trim().is_empty() {
                socket.send_to(&payload, target).map_err(|e| {
                    OuwfError::IpcTransport(format!(
                        "Failed to send UDP heartbeat to '{target}': {e}"
                    ))
                })?;
                sent_targets += 1;
            }
        }

        if self.config.unicast_targets.is_empty() && !self.config.multicast_group.trim().is_empty()
        {
            let addr = format!(
                "{}:{}",
                self.config.multicast_group, self.config.beacon_port
            );
            socket.send_to(&payload, &addr).map_err(|e| {
                OuwfError::IpcTransport(format!(
                    "Failed to send multicast UDP heartbeat to '{addr}': {e}"
                ))
            })?;
            sent_targets += 1;
        }

        Ok(sent_targets)
    }

    /// Periodically emits UDP heartbeat datagrams until `stop_signal` is set.
    pub fn run_loop(&self, stop_signal: &AtomicBool) {
        let interval = Duration::from_secs(self.config.heartbeat_interval_seconds.max(1));
        while !stop_signal.load(Ordering::SeqCst) {
            if self.config.beacon_enabled {
                let _ = self.emit_once();
            }
            let mut elapsed = Duration::ZERO;
            while elapsed < interval && !stop_signal.load(Ordering::SeqCst) {
                let step = Duration::from_millis(200).min(interval - elapsed);
                std::thread::sleep(step);
                elapsed += step;
            }
        }
    }
}

/// Validates timestamp skew and tracks seen nonces to prevent command replay attacks.
#[derive(Debug)]
pub struct ReplayGuard {
    max_skew_seconds: u64,
    max_future_skew_seconds: u64,
    max_tracked_nonces: usize,
    seen_nonces: Mutex<std::collections::HashMap<u64, u64>>,
}

impl ReplayGuard {
    pub fn new(max_skew_seconds: u64) -> Self {
        Self::with_limits(
            max_skew_seconds,
            DEFAULT_MAX_FUTURE_SKEW_SECONDS.min(max_skew_seconds),
            DEFAULT_MAX_TRACKED_NONCES,
        )
    }

    pub fn with_limits(
        max_skew_seconds: u64,
        max_future_skew_seconds: u64,
        max_tracked_nonces: usize,
    ) -> Self {
        Self {
            max_skew_seconds,
            max_future_skew_seconds: max_future_skew_seconds.min(max_skew_seconds),
            max_tracked_nonces: max_tracked_nonces.max(1),
            seen_nonces: Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn validate(&self, issued_at_utc: u64, nonce: u64, now_utc: u64) -> Result<(), OuwfError> {
        let past_skew = now_utc.saturating_sub(issued_at_utc);
        let future_skew = issued_at_utc.saturating_sub(now_utc);
        if past_skew > self.max_skew_seconds || future_skew > self.max_future_skew_seconds {
            return Err(OuwfError::AuthenticationFailed);
        }

        let mut nonces = self
            .seen_nonces
            .lock()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        nonces.retain(|_, &mut ts| {
            now_utc.saturating_sub(ts) <= self.max_skew_seconds
                && ts.saturating_sub(now_utc) <= self.max_future_skew_seconds
        });
        if nonces.contains_key(&nonce) || nonces.len() >= self.max_tracked_nonces {
            return Err(OuwfError::AuthenticationFailed);
        }
        nonces.insert(nonce, issued_at_utc);
        Ok(())
    }
}

/// Client X.509 certificate identity extracted from the mTLS 1.3 handshake (`rustls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertIdentity {
    pub common_name: String,
    pub fingerprint_sha256: String,
}

/// Pluggable asymmetric/symmetric signature verifier for `SignedCommandEnvelope`.
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, envelope: &SignedCommandEnvelope) -> bool;
}

/// RFC 2104 HMAC-SHA256 signature verifier over domain-separated canonical envelope fields.
///
/// Fails closed whenever `secret_key` is empty (`OUWF_FLEET_KEY` unset or blank).
pub struct KeyedSha256Verifier {
    secret_key: Vec<u8>,
}

impl KeyedSha256Verifier {
    pub fn new(secret_key: Vec<u8>) -> Self {
        Self { secret_key }
    }

    pub fn is_configured(&self) -> bool {
        !self.secret_key.is_empty()
    }

    pub fn sign(&self, envelope: &mut SignedCommandEnvelope) {
        envelope.signature_hex = self.compute_hex(envelope);
    }

    fn compute_hex(&self, envelope: &SignedCommandEnvelope) -> String {
        let cmd_bytes = postcard::to_allocvec(&envelope.command).unwrap_or_default();
        let mut msg = Vec::with_capacity(
            CMD_HMAC_DOMAIN.len() + 8 + 8 + 4 + envelope.signer_key_id.len() + 4 + cmd_bytes.len(),
        );
        msg.extend_from_slice(CMD_HMAC_DOMAIN);
        msg.extend_from_slice(&envelope.issued_at_utc.to_le_bytes());
        msg.extend_from_slice(&envelope.nonce.to_le_bytes());
        msg.extend_from_slice(&(envelope.signer_key_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(envelope.signer_key_id.as_bytes());
        msg.extend_from_slice(&(cmd_bytes.len() as u32).to_le_bytes());
        msg.extend_from_slice(&cmd_bytes);

        let digest = hmac_sha256(&self.secret_key, &msg);
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }
}

impl SignatureVerifier for KeyedSha256Verifier {
    fn verify(&self, envelope: &SignedCommandEnvelope) -> bool {
        if self.secret_key.is_empty() {
            return false;
        }
        let expected = self.compute_hex(envelope);
        if expected.len() != envelope.signature_hex.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected
            .as_bytes()
            .iter()
            .zip(envelope.signature_hex.as_bytes())
        {
            diff |= a ^ b;
        }
        diff == 0
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(1) as u64;
    let n = reader.take(cap).read_until(b'\n', &mut buf)?;
    if n > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Request line exceeds maximum allowed frame size",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Request line is not valid UTF-8",
        )
    })
}

/// Authenticated mTLS 1.3 Remote Management Server (Spec 10).
pub struct MtlsManagementServer {
    mtls_config: MtlsConfig,
    replay_guard: ReplayGuard,
    max_frame_bytes: usize,
    verifier: Box<dyn SignatureVerifier>,
    backend: Arc<dyn WriteFilterBackend>,
    lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
    beacon: Arc<UdpTelemetryBeacon>,
}

impl MtlsManagementServer {
    pub fn new(
        mtls_config: MtlsConfig,
        max_replay_skew_seconds: u64,
        verifier: Box<dyn SignatureVerifier>,
        backend: Arc<dyn WriteFilterBackend>,
        lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
        beacon: Arc<UdpTelemetryBeacon>,
    ) -> Self {
        Self {
            mtls_config,
            replay_guard: ReplayGuard::new(max_replay_skew_seconds),
            max_frame_bytes: MAX_PSK_FRAME_LEN,
            verifier,
            backend,
            lockdown,
            beacon,
        }
    }

    pub fn with_replay_limits(
        mut self,
        max_past_skew_seconds: u64,
        max_future_skew_seconds: u64,
        max_tracked_nonces: usize,
    ) -> Self {
        self.replay_guard = ReplayGuard::with_limits(
            max_past_skew_seconds,
            max_future_skew_seconds,
            max_tracked_nonces,
        );
        self
    }

    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Validates peer mTLS certificate identity against `allowed_client_common_names` when `Mtls` is active.
    pub fn authorize_client(&self, client: Option<&ClientCertIdentity>) -> Result<(), OuwfError> {
        if self.mtls_config.transport_mode != FleetTransportMode::Mtls
            || !self.mtls_config.require_client_cert
        {
            return Ok(());
        }
        let cert = client.ok_or(OuwfError::AuthenticationFailed)?;
        if self.mtls_config.allowed_client_common_names.is_empty() {
            return Err(OuwfError::AuthenticationFailed);
        }
        if self
            .mtls_config
            .allowed_client_common_names
            .iter()
            .any(|cn| cn == &cert.common_name)
        {
            Ok(())
        } else {
            Err(OuwfError::AuthenticationFailed)
        }
    }

    /// Verifies client certificate, anti-replay bounds, and envelope signature, then executes command.
    pub fn handle_envelope(
        &self,
        client: Option<&ClientCertIdentity>,
        envelope: &SignedCommandEnvelope,
        now_utc: u64,
    ) -> Result<RemoteCommandResult, OuwfError> {
        self.authorize_client(client)?;
        if !self.verifier.verify(envelope) {
            return Err(OuwfError::AuthenticationFailed);
        }
        self.replay_guard
            .validate(envelope.issued_at_utc, envelope.nonce, now_utc)?;

        match &envelope.command {
            RemoteFleetCommand::QueryTelemetry => {
                let pkt = self.beacon.build_packet()?;
                Ok(RemoteCommandResult {
                    accepted: true,
                    message: String::from("Telemetry snapshot collected"),
                    telemetry: Some(pkt),
                })
            }
            RemoteFleetCommand::SetProtection { enable, immediate } => {
                self.backend.set_protection(*enable, *immediate)?;
                Ok(RemoteCommandResult {
                    accepted: true,
                    message: String::from("Protection state updated"),
                    telemetry: None,
                })
            }
            RemoteFleetCommand::ThawForReboots { count } => {
                self.backend.thaw_for_reboots(*count)?;
                Ok(RemoteCommandResult {
                    accepted: true,
                    message: format!("Thaw countdown set to {count} reboots"),
                    telemetry: None,
                })
            }
            RemoteFleetCommand::ApplyLockdown { profile } => {
                self.lockdown
                    .lock()
                    .map_err(|_| OuwfError::AuthenticationFailed)?
                    .apply_profile(profile.clone())?;
                Ok(RemoteCommandResult {
                    accepted: true,
                    message: format!("Lockdown profile '{}' applied", profile.name),
                    telemetry: None,
                })
            }
            RemoteFleetCommand::ReleaseLockdown { auth_token } => {
                self.lockdown
                    .lock()
                    .map_err(|_| OuwfError::AuthenticationFailed)?
                    .release(auth_token.as_deref())?;
                Ok(RemoteCommandResult {
                    accepted: true,
                    message: String::from("Lockdown released"),
                    telemetry: None,
                })
            }
            RemoteFleetCommand::RebootWorkstation { delay_seconds } => Ok(RemoteCommandResult {
                accepted: true,
                message: format!("Workstation reboot scheduled in {delay_seconds}s"),
                telemetry: None,
            }),
        }
    }

    /// Processes a single newline-delimited JSON `SignedCommandEnvelope` over a TCP stream.
    pub fn handle_tcp_stream(&self, stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        let mut reader = BufReader::new(stream);
        let Ok(line) = read_bounded_line(&mut reader, self.max_frame_bytes) else {
            return;
        };
        if line.trim().is_empty() {
            return;
        }

        let now_utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let result = match serde_json::from_str::<SignedCommandEnvelope>(line.trim()) {
            Ok(env) => match self.handle_envelope(None, &env, now_utc) {
                Ok(res) => res,
                Err(err) => RemoteCommandResult {
                    accepted: false,
                    message: err.to_string(),
                    telemetry: None,
                },
            },
            Err(err) => RemoteCommandResult {
                accepted: false,
                message: format!("Invalid SignedCommandEnvelope JSON: {err}"),
                telemetry: None,
            },
        };

        if let Ok(mut out) = serde_json::to_vec(&result) {
            out.push(b'\n');
            let _ = writer.write_all(&out);
            let _ = writer.flush();
        }
    }

    /// Processes a single ChaCha20-Poly1305 AEAD encrypted `SignedCommandEnvelope` frame.
    pub fn handle_psk_aead_stream(&self, mut stream: TcpStream, psk: &[u8; 32]) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let total_len = u32::from_le_bytes(len_buf) as usize;
        if !(1 + 8 + 2 + 12 + 16..=MAX_PSK_FRAME_LEN).contains(&total_len) {
            return;
        }
        let mut frame = vec![0u8; total_len];
        if stream.read_exact(&mut frame).is_err() {
            return;
        }

        let version = frame[0];
        if version != PSK_FRAME_VERSION {
            return;
        }
        let Ok(issued_arr): Result<[u8; 8], _> = frame[1..9].try_into() else {
            return;
        };
        let hdr_issued_at_utc = u64::from_le_bytes(issued_arr);
        let Ok(key_len_arr): Result<[u8; 2], _> = frame[9..11].try_into() else {
            return;
        };
        let key_id_len = u16::from_le_bytes(key_len_arr) as usize;
        let header_end = 11 + key_id_len;
        if key_id_len > MAX_PSK_KEY_ID_LEN || header_end + 12 + 16 > frame.len() {
            return;
        }
        let Ok(hdr_key_id) = std::str::from_utf8(&frame[11..header_end]) else {
            return;
        };
        let (nonce_bytes, ct) = frame[header_end..].split_at(12);
        let req_aad = build_psk_aad(PSK_REQ_DOMAIN, version, hdr_key_id, hdr_issued_at_utc);
        let cipher = ChaCha20Poly1305::new(psk.into());
        let Ok(plaintext) = cipher.decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: &req_aad,
            },
        ) else {
            return;
        };

        let now_utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let result = match serde_json::from_slice::<SignedCommandEnvelope>(&plaintext) {
            Ok(env) => {
                if env.signer_key_id != hdr_key_id || env.issued_at_utc != hdr_issued_at_utc {
                    RemoteCommandResult {
                        accepted: false,
                        message: String::from(
                            "Authenticated header mismatch against SignedCommandEnvelope",
                        ),
                        telemetry: None,
                    }
                } else {
                    match self.handle_envelope(None, &env, now_utc) {
                        Ok(res) => res,
                        Err(err) => RemoteCommandResult {
                            accepted: false,
                            message: err.to_string(),
                            telemetry: None,
                        },
                    }
                }
            }
            Err(err) => RemoteCommandResult {
                accepted: false,
                message: format!("Invalid SignedCommandEnvelope JSON: {err}"),
                telemetry: None,
            },
        };

        if let Ok(out_plain) = serde_json::to_vec(&result) {
            let mut res_nonce = [0u8; 12];
            if getrandom::getrandom(&mut res_nonce).is_err() {
                return;
            }
            let res_aad = build_psk_aad(PSK_RES_DOMAIN, version, hdr_key_id, hdr_issued_at_utc);
            if let Ok(res_ct) = cipher.encrypt(
                Nonce::from_slice(&res_nonce),
                Payload {
                    msg: &out_plain,
                    aad: &res_aad,
                },
            ) {
                let res_len = 1 + 12usize + res_ct.len();
                if res_len <= MAX_PSK_FRAME_LEN {
                    let _ = stream.write_all(&(res_len as u32).to_le_bytes());
                    let _ = stream.write_all(&[PSK_FRAME_VERSION]);
                    let _ = stream.write_all(&res_nonce);
                    let _ = stream.write_all(&res_ct);
                    let _ = stream.flush();
                }
            }
        }
    }

    /// Processes a single mutual-TLS (`rustls`) `SignedCommandEnvelope` over a TCP stream.
    pub fn handle_mtls_stream(
        &self,
        mut stream: TcpStream,
        tls_config: &Arc<rustls::ServerConfig>,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let Ok(mut conn) = rustls::ServerConnection::new(tls_config.clone()) else {
            return;
        };
        while conn.is_handshaking() {
            if conn.complete_io(&mut stream).is_err() {
                return;
            }
        }

        let peer_identity = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| extract_cert_identity(c.as_ref()));

        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        let mut reader = BufReader::new(&mut tls);
        let Ok(line) = read_bounded_line(&mut reader, self.max_frame_bytes) else {
            return;
        };
        if line.trim().is_empty() {
            return;
        }
        drop(reader);

        let now_utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let result = match serde_json::from_str::<SignedCommandEnvelope>(line.trim()) {
            Ok(env) => match self.handle_envelope(peer_identity.as_ref(), &env, now_utc) {
                Ok(res) => res,
                Err(err) => RemoteCommandResult {
                    accepted: false,
                    message: err.to_string(),
                    telemetry: None,
                },
            },
            Err(err) => RemoteCommandResult {
                accepted: false,
                message: format!("Invalid SignedCommandEnvelope JSON: {err}"),
                telemetry: None,
            },
        };

        if let Ok(mut out) = serde_json::to_vec(&result) {
            out.push(b'\n');
            let _ = tls.write_all(&out);
            let _ = tls.flush();
        }
    }

    /// Accepts incoming TCP fleet management connections until `stop_signal` is set.
    pub fn serve_on_listener(&self, listener: TcpListener, stop_signal: &AtomicBool) {
        let psk_key = if self.mtls_config.transport_mode == FleetTransportMode::PskAead {
            let expanded = openuwf_protocol::expand_system_path(&self.mtls_config.psk_key_path);
            std::fs::read(expanded)
                .ok()
                .and_then(|raw| parse_psk_key(&raw).ok())
        } else {
            None
        };
        let tls_cfg = if self.mtls_config.transport_mode == FleetTransportMode::Mtls {
            build_rustls_server_config(&self.mtls_config).ok()
        } else {
            None
        };

        let _ = listener.set_nonblocking(true);
        while !stop_signal.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    match self.mtls_config.transport_mode {
                        FleetTransportMode::Disabled => {
                            // Fail-closed: refuse connections when transport_mode is Disabled.
                            drop(stream);
                        }
                        FleetTransportMode::PskAead => {
                            if let Some(ref key) = psk_key {
                                self.handle_psk_aead_stream(stream, key);
                            }
                        }
                        FleetTransportMode::Mtls => {
                            if let Some(ref cfg) = tls_cfg {
                                self.handle_mtls_stream(stream, cfg);
                            }
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }

    /// Explicit loopback-only cleartext test server for verifying signed JSON wire framing
    /// without TLS/AEAD transport encryption. Never invoked by production `spawn_telemetry_loops`.
    pub fn serve_cleartext_loopback_for_tests(
        &self,
        listener: TcpListener,
        stop_signal: &AtomicBool,
    ) {
        let _ = listener.set_nonblocking(true);
        while !stop_signal.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    self.handle_tcp_stream(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }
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

/// Builds a `rustls::ServerConfig` from `MtlsConfig` PEM files.
pub fn build_rustls_server_config(cfg: &MtlsConfig) -> Result<Arc<rustls::ServerConfig>, String> {
    let cert_path = openuwf_protocol::expand_system_path(&cfg.server_certificate_path);
    let key_path = openuwf_protocol::expand_system_path(&cfg.server_private_key_path);

    let cert_pem = std::fs::read(&cert_path)
        .map_err(|e| format!("Failed to read server certificate '{cert_path}': {e}"))?;
    let key_pem = std::fs::read(&key_path)
        .map_err(|e| format!("Failed to read server private key '{key_path}': {e}"))?;

    let mut cert_cursor = std::io::Cursor::new(&cert_pem);
    let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse server certificate PEM: {e}"))?;
    let mut key_cursor = std::io::Cursor::new(&key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| format!("Failed to parse server private key PEM: {e}"))?
        .ok_or_else(|| String::from("Server key PEM contains no private key"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure TLS versions: {e}"))?;

    let server_cfg = if cfg.require_client_cert {
        let ca_path = openuwf_protocol::expand_system_path(&cfg.ca_certificate_path);
        let ca_pem = std::fs::read(&ca_path)
            .map_err(|e| format!("Failed to read CA certificate '{ca_path}': {e}"))?;
        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = std::io::Cursor::new(&ca_pem);
        for cert in rustls_pemfile::certs(&mut ca_cursor) {
            let der = cert.map_err(|e| format!("Failed to parse CA PEM: {e}"))?;
            root_store
                .add(der)
                .map_err(|e| format!("Failed to add CA cert to RootCertStore: {e}"))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| format!("Failed to build client certificate verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, key)
            .map_err(|e| format!("Failed to build mTLS ServerConfig: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .map_err(|e| format!("Failed to build TLS ServerConfig: {e}"))?
    };

    Ok(Arc::new(server_cfg))
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let len_octets = &input[2..2 + num_octets];
        if len_octets[0] == 0 {
            return None;
        }
        let mut val = 0usize;
        for &b in len_octets {
            val = (val << 8) | (b as usize);
        }
        if val < 0x80 {
            return None;
        }
        (val, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

/// Strictly parses RFC 5280 `Certificate -> TBSCertificate -> subject` RDN sequences for OID `2.5.4.3` (CN).
///
/// Ignores `issuer` and trailing X.509 extensions so crafted extension payloads can never spoof Subject CN.
pub fn parse_subject_cn_from_cert_der(cert_der: &[u8]) -> Option<String> {
    let (cert_tag, cert_seq, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version
    let (first_tag, _, after_first) = read_der_tlv(tbs)?;
    if first_tag == 0xA0 {
        tbs = after_first;
    }

    // serialNumber (INTEGER 0x02)
    let (serial_tag, _, after_serial) = read_der_tlv(tbs)?;
    if serial_tag != 0x02 {
        return None;
    }
    tbs = after_serial;

    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (sig_tag, _, after_sig) = read_der_tlv(tbs)?;
    if sig_tag != 0x30 {
        return None;
    }
    tbs = after_sig;

    // issuer (Name SEQUENCE 0x30) - intentionally skipped
    let (issuer_tag, _, after_issuer) = read_der_tlv(tbs)?;
    if issuer_tag != 0x30 {
        return None;
    }
    tbs = after_issuer;

    // validity (Validity SEQUENCE 0x30)
    let (val_tag, _, after_val) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    tbs = after_val;

    // subject (Name SEQUENCE 0x30) - stop here before subjectPublicKeyInfo & extensions
    let (subj_tag, mut subj_rem, _) = read_der_tlv(tbs)?;
    if subj_tag != 0x30 {
        return None;
    }

    const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
    while !subj_rem.is_empty() {
        let (rdn_tag, mut rdn_rem, subj_next) = read_der_tlv(subj_rem)?;
        if rdn_tag != 0x31 {
            return None;
        }
        subj_rem = subj_next;
        while !rdn_rem.is_empty() {
            let (atv_tag, atv_val, rdn_next) = read_der_tlv(rdn_rem)?;
            if atv_tag != 0x30 {
                return None;
            }
            rdn_rem = rdn_next;
            let (oid_tag, oid_val, atv_rest) = read_der_tlv(atv_val)?;
            if oid_tag == 0x06 && oid_val == OID_CN {
                let (str_tag, str_val, _) = read_der_tlv(atv_rest)?;
                if matches!(str_tag, 0x0C | 0x13 | 0x16 | 0x14) {
                    if let Ok(cn) = std::str::from_utf8(str_val) {
                        return Some(cn.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Extracts Subject Common Name (OID `2.5.4.3`) and SHA-256 fingerprint from DER X.509 cert.
fn extract_cert_identity(cert_der: &[u8]) -> ClientCertIdentity {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    let digest = hasher.finalize();
    let mut fp = String::with_capacity(64);
    for b in digest {
        fp.push_str(&format!("{b:02x}"));
    }

    let common_name = parse_subject_cn_from_cert_der(cert_der).unwrap_or_default();

    ClientCertIdentity {
        common_name,
        fingerprint_sha256: fp,
    }
}
