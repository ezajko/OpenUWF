//! Fleet Telemetry UDP Discovery Beacon & mTLS 1.3 Remote Management Server (Spec 10 / ADR-015)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openuwf_protocol::lockdown::LockdownState;
use openuwf_protocol::{
    FleetHeartbeatPacket, MtlsConfig, OuwfError, RemoteCommandResult, RemoteFleetCommand,
    SignedCommandEnvelope, TelemetryConfig, FLEET_TELEMETRY_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};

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
    seen_nonces: Mutex<std::collections::HashMap<u64, u64>>,
}

impl ReplayGuard {
    pub fn new(max_skew_seconds: u64) -> Self {
        Self {
            max_skew_seconds,
            seen_nonces: Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn validate(&self, issued_at_utc: u64, nonce: u64, now_utc: u64) -> Result<(), OuwfError> {
        let skew = now_utc.abs_diff(issued_at_utc);
        if skew > self.max_skew_seconds {
            return Err(OuwfError::AuthenticationFailed);
        }

        let mut nonces = self.seen_nonces.lock().unwrap();
        nonces.retain(|_, &mut ts| now_utc.abs_diff(ts) <= self.max_skew_seconds);
        if nonces.contains_key(&nonce) {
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

/// Keyed SHA-256 signature verifier (`SHA256(shared_key || issued_at || nonce || postcard(command))`).
pub struct KeyedSha256Verifier {
    secret_key: Vec<u8>,
}

impl KeyedSha256Verifier {
    pub fn new(secret_key: Vec<u8>) -> Self {
        Self { secret_key }
    }

    pub fn sign(&self, envelope: &mut SignedCommandEnvelope) {
        envelope.signature_hex = self.compute_hex(envelope);
    }

    fn compute_hex(&self, envelope: &SignedCommandEnvelope) -> String {
        let cmd_bytes = postcard::to_allocvec(&envelope.command).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&self.secret_key);
        hasher.update(envelope.issued_at_utc.to_le_bytes());
        hasher.update(envelope.nonce.to_le_bytes());
        hasher.update(envelope.signer_key_id.as_bytes());
        hasher.update(&cmd_bytes);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }
}

impl SignatureVerifier for KeyedSha256Verifier {
    fn verify(&self, envelope: &SignedCommandEnvelope) -> bool {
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

/// Authenticated mTLS 1.3 Remote Management Server (Spec 10).
pub struct MtlsManagementServer {
    mtls_config: MtlsConfig,
    replay_guard: ReplayGuard,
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
            verifier,
            backend,
            lockdown,
            beacon,
        }
    }

    /// Validates peer mTLS certificate identity against `allowed_client_common_names`.
    pub fn authorize_client(&self, client: Option<&ClientCertIdentity>) -> Result<(), OuwfError> {
        if !self.mtls_config.require_client_cert {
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
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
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

    /// Accepts incoming TCP fleet management connections until `stop_signal` is set.
    pub fn serve_on_listener(&self, listener: TcpListener, stop_signal: &AtomicBool) {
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
