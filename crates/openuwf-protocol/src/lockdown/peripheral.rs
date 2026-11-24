//! Subdomain 1.2: Peripheral & Hardware Policy Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Display topology enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DisplayTopologyPolicy {
    #[default]
    AllowAny,
    EnforceSingleDisplay,
    EnforceMirrorOnly,
}

/// Declarative peripheral and hardware control policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeripheralPolicy {
    pub block_usb_storage: bool,
    pub allow_hid_devices: bool,
    pub display_policy: DisplayTopologyPolicy,
    pub block_bluetooth_transfer: bool,
    pub block_wifi_direct: bool,
    pub block_print_spooler: bool,
    pub pnp_check_interval_ms: u32,
}

impl Default for PeripheralPolicy {
    fn default() -> Self {
        Self {
            block_usb_storage: true,
            allow_hid_devices: true,
            display_policy: DisplayTopologyPolicy::EnforceSingleDisplay,
            block_bluetooth_transfer: true,
            block_wifi_direct: true,
            block_print_spooler: true,
            pnp_check_interval_ms: 1000,
        }
    }
}

impl PeripheralPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.pnp_check_interval_ms < 50 {
            return Err(ConfigError::InvalidValue(
                "pnp_check_interval_ms cannot be less than 50ms",
            ));
        }
        Ok(())
    }
}
