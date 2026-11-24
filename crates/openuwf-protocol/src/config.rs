//! Typed Configuration Schemas and Semantic Validation (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Master configuration model representing the entire OpenUWF runtime state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenUwfConfig {
    pub service: ServiceConfig,
    pub overlay: OverlayConfig,
    pub watchdog: WatchdogConfig,
    pub auth: AuthConfig,
    pub maintenance: MaintenanceConfig,
    pub exam: ExamConfig,
    pub mtls: MtlsConfig,
}

impl Default for OpenUwfConfig {
    fn default() -> Self {
        Self {
            service: ServiceConfig::default(),
            overlay: OverlayConfig::default(),
            watchdog: WatchdogConfig::default(),
            auth: AuthConfig::default(),
            maintenance: MaintenanceConfig::default(),
            exam: ExamConfig::default(),
            mtls: MtlsConfig::default(),
        }
    }
}

impl OpenUwfConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.service.validate()?;
        self.overlay.validate()?;
        self.watchdog.validate()?;
        self.auth.validate()?;
        self.maintenance.validate()?;
        self.exam.validate()?;
        self.mtls.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceConfig {
    pub pipe_name: String,
    pub driver_device_name: String,
    pub wmi_namespace: String,
    pub log_level: String,
    pub max_concurrent_ipc_clients: u32,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            pipe_name: String::from(r"\\.\pipe\OpenUWF_IPC"),
            driver_device_name: String::from(r"\\.\OpenUWFControl"),
            wmi_namespace: String::from(r"root\openuwf"),
            log_level: String::from("info"),
            max_concurrent_ipc_clients: 16,
        }
    }
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.pipe_name.is_empty() || !self.pipe_name.starts_with(r"\\.\pipe\") {
            return Err(ConfigError::InvalidValue(
                "pipe_name must start with \\\\.\\pipe\\",
            ));
        }
        if self.driver_device_name.is_empty() || !self.driver_device_name.starts_with(r"\\.\") {
            return Err(ConfigError::InvalidValue(
                "driver_device_name must start with \\\\.\\",
            ));
        }
        if self.wmi_namespace.is_empty() || !self.wmi_namespace.starts_with(r"root\") {
            return Err(ConfigError::InvalidValue(
                "wmi_namespace must start with root\\",
            ));
        }
        if self.max_concurrent_ipc_clients == 0 || self.max_concurrent_ipc_clients > 128 {
            return Err(ConfigError::InvalidValue(
                "max_concurrent_ipc_clients must be between 1 and 128",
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
            overlay_type: 2, // Hybrid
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
        if self.swap_file_path.is_empty() {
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthConfig {
    pub session_ttl_seconds: u64,
    pub max_failed_attempts: u32,
    pub lockout_duration_seconds: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_seconds: 900, // 15 minutes
            max_failed_attempts: 5,
            lockout_duration_seconds: 300, // 5 minutes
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExamConfig {
    pub allowed_lms_url: String,
    pub block_usb_storage: bool,
    pub process_poll_interval_ms: u64,
}

impl Default for ExamConfig {
    fn default() -> Self {
        Self {
            allowed_lms_url: String::new(),
            block_usb_storage: true,
            process_poll_interval_ms: 100,
        }
    }
}

impl ExamConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.process_poll_interval_ms < 20 {
            return Err(ConfigError::InvalidValue(
                "process_poll_interval_ms cannot be below 20ms",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MtlsConfig {
    pub enabled: bool,
    pub listen_port: u16,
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
            listen_port: 8443,
            ca_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\ca.crt"),
            server_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\node.crt"),
            server_private_key_path: String::from(r"%ProgramData%\OpenUWF\certs\node.key"),
            require_client_cert: true,
            allowed_client_common_names: Vec::new(),
        }
    }
}

impl MtlsConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.enabled {
            if self.listen_port == 0 {
                return Err(ConfigError::InvalidValue("mTLS listen_port cannot be 0"));
            }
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
        Ok(())
    }
}

/// Safely expands system environment variable templates (e.g. `%SystemDrive%`, `%SystemRoot%`, `%ProgramData%`).
///
/// Prevents hardcoding drive letters (`C:\`) by dynamically resolving system locations.
#[cfg(feature = "std")]
pub fn expand_system_path(raw_path: &str) -> String {
    let mut expanded = raw_path.to_string();

    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let system_root = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| format!("{system_drive}\\Windows"));
    let program_data = std::env::var("ProgramData")
        .unwrap_or_else(|_| format!("{system_drive}\\ProgramData"));

    expanded = expanded.replace("%SystemDrive%", &system_drive);
    expanded = expanded.replace("%SystemRoot%", &system_root);
    expanded = expanded.replace("%WINDIR%", &system_root);
    expanded = expanded.replace("%ProgramData%", &program_data);

    expanded
}
