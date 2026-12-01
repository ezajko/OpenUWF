//! Typed Configuration Schemas and Semantic Validation (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Operational protection model (Spec 11 / ADR-016).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ProtectionMode {
    /// Microsoft UWF-compatible mode: FltMgr file/folder exclusions, WMI parity,
    /// and strict Tier 1 RAM ceiling + watchdog thresholds.
    #[default]
    Uwf,
    /// Deep Freeze-style mode: FltMgr file exclusions bypassed on hot I/O,
    /// persistent ThawSpace volume/VHDX for user data, and Tier 2 disk-backed
    /// spillover prioritized with ThawForNReboots maintenance windows.
    DeepFreeze,
}

fn default_thaw_space_drive() -> char {
    'T'
}

fn default_thaw_space_vhdx_path() -> String {
    String::from(r"%ProgramData%\OpenUWF\thawspace.vhdx")
}

fn default_thaw_space_size_mb() -> u64 {
    10_240
}

fn default_true() -> bool {
    true
}

/// Persistent ThawSpace virtual volume configuration for `ProtectionMode::DeepFreeze` (Spec 11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThawSpaceConfig {
    pub enabled: bool,
    #[serde(default = "default_thaw_space_drive")]
    pub drive_letter: char,
    #[serde(default = "default_thaw_space_vhdx_path")]
    pub vhdx_path: String,
    #[serde(default = "default_thaw_space_size_mb")]
    pub size_mb: u64,
    #[serde(default = "default_true")]
    pub auto_mount: bool,
}

impl Default for ThawSpaceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            drive_letter: default_thaw_space_drive(),
            vhdx_path: default_thaw_space_vhdx_path(),
            size_mb: default_thaw_space_size_mb(),
            auto_mount: true,
        }
    }
}

impl ThawSpaceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.enabled {
            if !self.drive_letter.is_ascii_uppercase() || self.drive_letter == 'C' {
                return Err(ConfigError::InvalidValue(
                    "thaw_space.drive_letter must be an uppercase ASCII letter A-Z other than C",
                ));
            }
            if self.vhdx_path.trim().is_empty() {
                return Err(ConfigError::MissingRequired("thaw_space.vhdx_path"));
            }
            if self.size_mb < 64 {
                return Err(ConfigError::InvalidValue(
                    "thaw_space.size_mb must be at least 64 MB when enabled",
                ));
            }
        }
        Ok(())
    }
}

/// Master configuration model representing the entire OpenUWF runtime state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenUwfConfig {
    #[serde(default)]
    pub protection_mode: ProtectionMode,
    #[serde(default)]
    pub thaw_space: ThawSpaceConfig,
    pub service: ServiceConfig,
    pub overlay: OverlayConfig,
    pub watchdog: WatchdogConfig,
    pub auth: AuthConfig,
    pub maintenance: MaintenanceConfig,
    #[serde(default)]
    pub lockdown: LockdownConfig,
    pub mtls: MtlsConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

impl Default for OpenUwfConfig {
    fn default() -> Self {
        Self {
            protection_mode: ProtectionMode::default(),
            thaw_space: ThawSpaceConfig::default(),
            service: ServiceConfig::default(),
            overlay: OverlayConfig::default(),
            watchdog: WatchdogConfig::default(),
            auth: AuthConfig::default(),
            maintenance: MaintenanceConfig::default(),
            lockdown: LockdownConfig::default(),
            mtls: MtlsConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

impl OpenUwfConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.thaw_space.validate()?;
        self.service.validate()?;
        self.overlay.validate()?;
        self.watchdog.validate()?;
        self.auth.validate()?;
        self.maintenance.validate()?;
        self.lockdown.validate()?;
        self.mtls.validate()?;
        self.telemetry.validate()?;
        Ok(())
    }

    /// Returns `true` when path-based FltMgr exclusions are active (`Uwf` mode).
    /// In `DeepFreeze` mode, path-matching overhead is bypassed in favor of `ThawSpace`.
    pub fn effective_exclusions_enabled(&self) -> bool {
        matches!(self.protection_mode, ProtectionMode::Uwf)
    }
}

fn default_telemetry_pipe_name() -> String {
    String::from(r"\\.\pipe\OpenUWF_Telemetry")
}

fn default_profiles_dir() -> String {
    String::from(r"%ProgramData%\OpenUWF\profiles")
}

fn default_max_frame_size_bytes() -> u32 {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceConfig {
    pub pipe_name: String,
    #[serde(default = "default_telemetry_pipe_name")]
    pub telemetry_pipe_name: String,
    pub driver_device_name: String,
    pub wmi_namespace: String,
    #[serde(default = "default_profiles_dir")]
    pub profiles_dir: String,
    pub log_level: String,
    pub max_concurrent_ipc_clients: u32,
    #[serde(default = "default_max_frame_size_bytes")]
    pub max_frame_size_bytes: u32,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            pipe_name: String::from(r"\\.\pipe\OpenUWF_IPC"),
            telemetry_pipe_name: default_telemetry_pipe_name(),
            driver_device_name: String::from(r"\\.\OpenUWFControl"),
            wmi_namespace: String::from(r"root\openuwf"),
            profiles_dir: default_profiles_dir(),
            log_level: String::from("info"),
            max_concurrent_ipc_clients: 16,
            max_frame_size_bytes: default_max_frame_size_bytes(),
        }
    }
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.pipe_name.trim().is_empty()
            || !self.pipe_name.starts_with(r"\\.\pipe\")
            || self.pipe_name[r"\\.\pipe\".len()..].trim().is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "pipe_name must start with \\\\.\\pipe\\",
            ));
        }
        if self.telemetry_pipe_name.trim().is_empty()
            || !self.telemetry_pipe_name.starts_with(r"\\.\pipe\")
            || self.telemetry_pipe_name[r"\\.\pipe\".len()..]
                .trim()
                .is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "telemetry_pipe_name must start with \\\\.\\pipe\\",
            ));
        }
        if self.pipe_name == self.telemetry_pipe_name {
            return Err(ConfigError::InvalidValue(
                "pipe_name and telemetry_pipe_name must be distinct",
            ));
        }
        if self.driver_device_name.trim().is_empty()
            || !self.driver_device_name.starts_with(r"\\.\")
            || self.driver_device_name[r"\\.\".len()..].trim().is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "driver_device_name must start with \\\\.\\",
            ));
        }
        if self.wmi_namespace.trim().is_empty()
            || !self.wmi_namespace.starts_with(r"root\")
            || self.wmi_namespace[r"root\".len()..].trim().is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "wmi_namespace must start with root\\",
            ));
        }
        if self.profiles_dir.trim().is_empty() {
            return Err(ConfigError::MissingRequired("profiles_dir"));
        }
        if !matches!(
            self.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            return Err(ConfigError::InvalidValue(
                "log_level must be one of: trace, debug, info, warn, error",
            ));
        }
        if self.max_concurrent_ipc_clients == 0 || self.max_concurrent_ipc_clients > 128 {
            return Err(ConfigError::InvalidValue(
                "max_concurrent_ipc_clients must be between 1 and 128",
            ));
        }
        if self.max_frame_size_bytes < 4096 || self.max_frame_size_bytes > 64 * 1024 * 1024 {
            return Err(ConfigError::InvalidValue(
                "max_frame_size_bytes must be between 4096 and 64 MB",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OverlayConfig {
    pub overlay_type: u32,
    pub tier1_ram_cache_bytes: u64,
    pub tier2_swap_file_bytes: u64,
    pub swap_file_path: String,
    pub warning_threshold_percent: u8,
    pub critical_reboot_threshold_percent: u8,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            overlay_type: 2,                                // Hybrid
            tier1_ram_cache_bytes: 1024 * 1024 * 1024,      // 1 GB
            tier2_swap_file_bytes: 20 * 1024 * 1024 * 1024, // 20 GB
            swap_file_path: String::from(r"%SystemDrive%\openuwf_swap.bin"),
            warning_threshold_percent: 80,
            critical_reboot_threshold_percent: 92,
        }
    }
}

impl OverlayConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.overlay_type > 2 {
            return Err(ConfigError::InvalidValue(
                "overlay_type must be 0 (RAM), 1 (Disk), or 2 (Hybrid)",
            ));
        }
        if self.warning_threshold_percent >= self.critical_reboot_threshold_percent {
            return Err(ConfigError::InvalidValue(
                "warning_threshold must be strictly less than critical_reboot_threshold",
            ));
        }
        if self.critical_reboot_threshold_percent > 98 {
            return Err(ConfigError::InvalidValue(
                "critical_reboot_threshold cannot exceed 98% to prevent BSOD",
            ));
        }
        if self.tier1_ram_cache_bytes < 128 * 1024 * 1024 {
            return Err(ConfigError::InvalidValue(
                "tier1_ram_cache_bytes must be at least 128 MB",
            ));
        }
        if (self.overlay_type == 1 || self.overlay_type == 2) && self.tier2_swap_file_bytes == 0 {
            return Err(ConfigError::InvalidValue(
                "tier2_swap_file_bytes must be > 0 for Disk or Hybrid overlay",
            ));
        }
        if self.swap_file_path.trim().is_empty() {
            return Err(ConfigError::MissingRequired("swap_file_path"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WatchdogConfig {
    pub poll_interval_ms: u64,
    pub critical_reboot_delay_seconds: u32,
    pub enable_toast_notifications: bool,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            poll_interval_ms: 2000,
            critical_reboot_delay_seconds: 60,
            enable_toast_notifications: true,
        }
    }
}

impl WatchdogConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.poll_interval_ms < 250 {
            return Err(ConfigError::InvalidValue(
                "poll_interval_ms cannot be lower than 250ms to prevent CPU saturation",
            ));
        }
        if self.critical_reboot_delay_seconds < 10 {
            return Err(ConfigError::InvalidValue(
                "critical_reboot_delay_seconds must be at least 10s",
            ));
        }
        Ok(())
    }
}

fn default_pbkdf2_iterations() -> u32 {
    crate::auth::DEFAULT_PBKDF2_ITERATIONS
}

fn default_challenge_ttl_seconds() -> u64 {
    crate::auth::DEFAULT_CHALLENGE_TTL_SECONDS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthConfig {
    pub session_ttl_seconds: u64,
    pub max_failed_attempts: u32,
    pub lockout_duration_seconds: u64,
    #[serde(default)]
    pub allow_elevated_admin_bypass: bool,
    #[serde(default = "default_pbkdf2_iterations")]
    pub pbkdf2_iterations: u32,
    #[serde(default = "default_challenge_ttl_seconds")]
    pub challenge_ttl_seconds: u64,
    #[serde(default)]
    pub passphrase_hash: Option<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_seconds: 900, // 15 minutes
            max_failed_attempts: 5,
            lockout_duration_seconds: 300, // 5 minutes
            allow_elevated_admin_bypass: false,
            pbkdf2_iterations: crate::auth::DEFAULT_PBKDF2_ITERATIONS,
            challenge_ttl_seconds: crate::auth::DEFAULT_CHALLENGE_TTL_SECONDS,
            passphrase_hash: None,
        }
    }
}

impl AuthConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.session_ttl_seconds == 0 {
            return Err(ConfigError::InvalidValue(
                "session_ttl_seconds must be greater than 0",
            ));
        }
        if self.max_failed_attempts == 0 {
            return Err(ConfigError::InvalidValue(
                "max_failed_attempts must be greater than 0",
            ));
        }
        if self.lockout_duration_seconds == 0 {
            return Err(ConfigError::InvalidValue(
                "lockout_duration_seconds must be greater than 0",
            ));
        }
        if self.challenge_ttl_seconds == 0 {
            return Err(ConfigError::InvalidValue(
                "challenge_ttl_seconds must be greater than 0",
            ));
        }
        if self.pbkdf2_iterations < crate::auth::MIN_PBKDF2_ITERATIONS {
            return Err(ConfigError::InvalidValue(
                "pbkdf2_iterations must be at least 10000",
            ));
        }
        if let Some(ref encoded) = self.passphrase_hash {
            crate::auth::PassphraseVerifier::parse(encoded)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaintenanceConfig {
    pub scheduled_cron: String,
    pub jitter_max_seconds: u64,
    pub script_runner_path: String,
    pub execution_timeout_seconds: u64,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            scheduled_cron: String::from("0 2 * * 3"), // 02:00 AM every Wednesday
            jitter_max_seconds: 900,                   // 15 minutes randomized delay
            script_runner_path: String::from(
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
            ),
            execution_timeout_seconds: 1800, // 30 minutes
        }
    }
}

impl MaintenanceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.scheduled_cron.trim().is_empty() {
            return Err(ConfigError::MissingRequired("scheduled_cron"));
        }
        if self.execution_timeout_seconds < 60 {
            return Err(ConfigError::InvalidValue(
                "execution_timeout_seconds must be at least 60s",
            ));
        }
        if self.script_runner_path.is_empty() {
            return Err(ConfigError::MissingRequired("script_runner_path"));
        }
        Ok(())
    }
}

fn default_lockdown_profile_name() -> String {
    String::from("default-lab")
}

/// Service startup lockdown policy reference (profiles live in `profiles_dir`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockdownConfig {
    #[serde(default = "default_lockdown_profile_name")]
    pub default_profile: String,
    #[serde(default)]
    pub auto_apply_on_boot: bool,
}

impl Default for LockdownConfig {
    fn default() -> Self {
        Self {
            default_profile: default_lockdown_profile_name(),
            auto_apply_on_boot: false,
        }
    }
}

impl LockdownConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.auto_apply_on_boot && self.default_profile.trim().is_empty() {
            return Err(ConfigError::MissingRequired("lockdown.default_profile"));
        }
        Ok(())
    }
}

fn default_mtls_listen_address() -> String {
    String::from("0.0.0.0")
}

fn default_psk_key_path() -> String {
    String::from(r"%ProgramData%\OpenUWF\fleet.key")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum FleetTransportMode {
    #[default]
    Disabled,
    PskAead,
    Mtls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MtlsConfig {
    pub enabled: bool,
    #[serde(default)]
    pub transport_mode: FleetTransportMode,
    #[serde(default = "default_mtls_listen_address")]
    pub listen_address: String,
    pub listen_port: u16,
    #[serde(default = "default_psk_key_path")]
    pub psk_key_path: String,
    pub ca_certificate_path: String,
    pub server_certificate_path: String,
    pub server_private_key_path: String,
    pub require_client_cert: bool,
    pub allowed_client_common_names: Vec<String>,
}

impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            transport_mode: FleetTransportMode::Disabled,
            listen_address: default_mtls_listen_address(),
            listen_port: 8443,
            psk_key_path: default_psk_key_path(),
            ca_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\ca.crt"),
            server_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\node.crt"),
            server_private_key_path: String::from(r"%ProgramData%\OpenUWF\certs\node.key"),
            require_client_cert: true,
            allowed_client_common_names: Vec::new(),
        }
    }
}

impl MtlsConfig {
    /// Returns `true` only when mTLS 1.3 transport is active and client certificate verification is enabled.
    pub fn effective_require_client_cert(&self) -> bool {
        self.enabled && self.transport_mode == FleetTransportMode::Mtls && self.require_client_cert
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.enabled {
            if self.listen_address.trim().is_empty() {
                return Err(ConfigError::MissingRequired("mtls.listen_address"));
            }
            if self.listen_port == 0 {
                return Err(ConfigError::InvalidValue("mTLS listen_port cannot be 0"));
            }
            match self.transport_mode {
                FleetTransportMode::PskAead => {
                    if self.psk_key_path.trim().is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "psk_key_path cannot be empty when PskAead transport is enabled",
                        ));
                    }
                }
                FleetTransportMode::Disabled | FleetTransportMode::Mtls => {
                    if self.ca_certificate_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS ca_certificate_path cannot be empty when mTLS is enabled",
                        ));
                    }
                    if self.server_certificate_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS server_certificate_path cannot be empty when mTLS is enabled",
                        ));
                    }
                    if self.server_private_key_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS server_private_key_path cannot be empty when mTLS is enabled",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Default IPv4 multicast group for UDP fleet discovery beacons (Spec 10).
pub const DEFAULT_TELEMETRY_MULTICAST_GROUP: &str = "239.255.79.85";
/// Default UDP port for fleet discovery beacons (Spec 10).
pub const DEFAULT_TELEMETRY_BEACON_PORT: u16 = 9876;
/// Default tolerance for incoming signed command timestamps slightly ahead of local clock.
pub const DEFAULT_MAX_FUTURE_SKEW_SECONDS: u64 = 5;
/// Default maximum active replay nonces retained in memory before failing closed.
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 65_536;

fn default_max_future_skew_seconds() -> u64 {
    DEFAULT_MAX_FUTURE_SKEW_SECONDS
}

fn default_max_tracked_nonces() -> usize {
    DEFAULT_MAX_TRACKED_NONCES
}

/// Declarative configuration for UDP Fleet Discovery & Heartbeat Telemetry (Spec 10).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryConfig {
    pub beacon_enabled: bool,
    pub multicast_group: String,
    pub beacon_port: u16,
    pub unicast_targets: Vec<String>,
    pub heartbeat_interval_seconds: u64,
    pub max_replay_skew_seconds: u64,
    #[serde(default = "default_max_future_skew_seconds")]
    pub max_future_skew_seconds: u64,
    #[serde(default = "default_max_tracked_nonces")]
    pub max_tracked_nonces: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            beacon_enabled: false,
            multicast_group: String::from(DEFAULT_TELEMETRY_MULTICAST_GROUP),
            beacon_port: DEFAULT_TELEMETRY_BEACON_PORT,
            unicast_targets: Vec::new(),
            heartbeat_interval_seconds: 30,
            max_replay_skew_seconds: 60,
            max_future_skew_seconds: DEFAULT_MAX_FUTURE_SKEW_SECONDS,
            max_tracked_nonces: DEFAULT_MAX_TRACKED_NONCES,
        }
    }
}

impl TelemetryConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.beacon_enabled {
            if self.beacon_port == 0 {
                return Err(ConfigError::InvalidValue(
                    "telemetry.beacon_port cannot be 0",
                ));
            }
            if self.multicast_group.trim().is_empty() && self.unicast_targets.is_empty() {
                return Err(ConfigError::MissingRequired(
                    "telemetry.multicast_group or unicast_targets must be set when beacon is enabled",
                ));
            }
        }
        if self.heartbeat_interval_seconds < 5 {
            return Err(ConfigError::InvalidValue(
                "telemetry.heartbeat_interval_seconds must be at least 5s",
            ));
        }
        if self.max_replay_skew_seconds < 5 {
            return Err(ConfigError::InvalidValue(
                "telemetry.max_replay_skew_seconds must be at least 5s",
            ));
        }
        if self.max_future_skew_seconds > self.max_replay_skew_seconds {
            return Err(ConfigError::InvalidValue(
                "telemetry.max_future_skew_seconds cannot exceed max_replay_skew_seconds",
            ));
        }
        if self.max_tracked_nonces == 0 {
            return Err(ConfigError::InvalidValue(
                "telemetry.max_tracked_nonces must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Safely expands system environment variable templates (e.g. `%SystemDrive%`, `%SystemRoot%`, `%ProgramData%`).
///
/// Prevents hardcoding drive letters (`C:\`) by dynamically resolving system locations.
#[cfg(feature = "std")]
pub fn expand_system_path(raw_path: &str) -> String {
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let system_root = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| format!("{system_drive}\\Windows"));
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| format!("{system_drive}\\ProgramData"));

    let mut out = String::with_capacity(raw_path.len());
    let mut rest = raw_path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if var_name.eq_ignore_ascii_case("SystemDrive") {
                out.push_str(&system_drive);
            } else if var_name.eq_ignore_ascii_case("SystemRoot")
                || var_name.eq_ignore_ascii_case("WINDIR")
            {
                out.push_str(&system_root);
            } else if var_name.eq_ignore_ascii_case("ProgramData") {
                out.push_str(&program_data);
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}
