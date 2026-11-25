//! Subdomain 1.3: Process Sentinel & Execution Containment Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Process containment operational mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExecutionContainmentMode {
    #[default]
    Disabled,
    AllowlistOnly,
    Denylist,
}

/// Description of an executable binary tracked by the process sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoredBinary {
    pub executable_name: String,
    pub path_pattern: Option<String>,
    pub expected_sha256: Option<String>,
    pub description: String,
}

/// Declarative process execution and anti-tamper policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub mode: ExecutionContainmentMode,
    pub binaries: Vec<MonitoredBinary>,
    pub block_virtualization: bool,
    pub enforce_bare_metal: bool,
    pub kiosk_primary_binary: Option<String>,
    pub auto_respawn_kiosk: bool,
    pub respawn_delay_ms: u32,
    pub poll_interval_ms: u32,
    pub max_kill_latency_ms: u32,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            mode: ExecutionContainmentMode::Disabled,
            binaries: Vec::new(),
            block_virtualization: true,
            enforce_bare_metal: false,
            kiosk_primary_binary: None,
            auto_respawn_kiosk: false,
            respawn_delay_ms: 1000,
            poll_interval_ms: 100,
            max_kill_latency_ms: 50,
        }
    }
}

impl ExecutionPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode == ExecutionContainmentMode::AllowlistOnly && self.binaries.is_empty() {
            return Err(ConfigError::InvalidValue(
                "ExecutionMode::AllowlistOnly requires at least one monitored binary in allowlist",
            ));
        }
        if self.poll_interval_ms < 10 {
            return Err(ConfigError::InvalidValue(
                "poll_interval_ms cannot be less than 10ms",
            ));
        }
        if self.auto_respawn_kiosk
            && self
                .kiosk_primary_binary
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(ConfigError::MissingRequired(
                "kiosk_primary_binary must be specified when auto_respawn_kiosk is true",
            ));
        }
        Ok(())
    }
}
