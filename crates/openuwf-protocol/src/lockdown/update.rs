//! Subdomain 1.7: System Update Containment Policy Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Declarative Windows Update and background transfer containment policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePolicy {
    pub block_windows_update: bool,
    pub pause_bits_service: bool,
    pub block_delivery_optimization: bool,
    pub suppress_reboot_notifications: bool,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            block_windows_update: true,
            pause_bits_service: true,
            block_delivery_optimization: true,
            suppress_reboot_notifications: true,
        }
    }
}

impl UpdatePolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        Ok(())
    }
}
