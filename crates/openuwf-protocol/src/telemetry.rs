//! Fleet Telemetry, UDP Discovery Beacon & Signed Remote Command Contracts (Spec 10)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::lockdown::LockdownProfile;

pub const FLEET_TELEMETRY_SCHEMA_VERSION: u16 = 1;

/// Compact UDP status packet broadcast by each OpenUWF workstation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetHeartbeatPacket {
    pub schema_version: u16,
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub filter_state: String,
    pub thaw_reboots_remaining: u32,
    pub tier1_ram_pct: f32,
    pub tier2_disk_pct: f32,
    pub lockdown_state: String,
    pub active_profile: Option<String>,
    pub timestamp_utc: u64,
    pub uptime_seconds: u64,
}

/// Authenticated remote management command executed via mTLS 1.3 server.
// `ApplyLockdown` preserves the unboxed `LockdownProfile` DTO contract from Spec 10.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RemoteFleetCommand {
    QueryTelemetry,
    SetProtection { enable: bool, immediate: bool },
    ThawForReboots { count: u32 },
    ApplyLockdown { profile: LockdownProfile },
    ReleaseLockdown { auth_token: Option<String> },
    RebootWorkstation { delay_seconds: u32 },
}

/// Replay-protected, cryptographically signed remote management envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedCommandEnvelope {
    pub command: RemoteFleetCommand,
    pub issued_at_utc: u64,
    pub nonce: u64,
    pub signer_key_id: String,
    pub signature_hex: String,
}

/// Structured response returned by `MtlsManagementServer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteCommandResult {
    pub accepted: bool,
    pub message: String,
    pub telemetry: Option<FleetHeartbeatPacket>,
}
