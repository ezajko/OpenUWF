//! Subdomain 1.2: Peripheral & Hardware Policy Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Standard USB Interface Class Codes (USB-IF Specifications)
pub const USB_CLASS_AUDIO: u8 = 0x01;
pub const USB_CLASS_COMMUNICATIONS: u8 = 0x02;
pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_CLASS_PHYSICAL: u8 = 0x05;
pub const USB_CLASS_IMAGE: u8 = 0x06;
pub const USB_CLASS_PRINTER: u8 = 0x07;
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;
pub const USB_CLASS_HUB: u8 = 0x09;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const USB_CLASS_SMART_CARD: u8 = 0x0B;
pub const USB_CLASS_VIDEO: u8 = 0x0E;
pub const USB_CLASS_WIRELESS_CONTROLLER: u8 = 0xE0;
pub const USB_CLASS_MISCELLANEOUS: u8 = 0xEF;

/// Display topology enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DisplayTopologyPolicy {
    #[default]
    AllowAny,
    EnforceSingleDisplay,
    EnforceMirrorOnly,
}

fn default_allowed_usb_classes() -> Vec<u8> {
    vec![USB_CLASS_HID, USB_CLASS_AUDIO]
}

fn default_blocked_usb_classes() -> Vec<u8> {
    vec![USB_CLASS_MASS_STORAGE]
}

/// Declarative peripheral and hardware control policy with device ID black/whitelists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeripheralPolicy {
    pub block_usb_storage: bool,
    pub allow_hid_devices: bool,
    pub display_policy: DisplayTopologyPolicy,
    pub block_bluetooth_transfer: bool,
    pub block_wifi_direct: bool,
    pub block_print_spooler: bool,
    pub pnp_check_interval_ms: u32,
    #[serde(default)]
    pub allowed_device_ids: Vec<String>,
    #[serde(default)]
    pub blocked_device_ids: Vec<String>,
    #[serde(default = "default_allowed_usb_classes")]
    pub allowed_usb_classes: Vec<u8>,
    #[serde(default = "default_blocked_usb_classes")]
    pub blocked_usb_classes: Vec<u8>,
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
            allowed_device_ids: Vec::new(),
            blocked_device_ids: Vec::new(),
            allowed_usb_classes: vec![USB_CLASS_HID, USB_CLASS_AUDIO],
            blocked_usb_classes: vec![USB_CLASS_MASS_STORAGE],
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
        for id in &self.blocked_device_ids {
            if id.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "Blocked device ID pattern cannot be empty",
                ));
            }
        }
        for id in &self.allowed_device_ids {
            if id.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "Allowed device ID pattern cannot be empty",
                ));
            }
        }
        Ok(())
    }

    /// Evaluates whether a physical or virtual PnP device is permitted under the active policy.
    pub fn is_device_permitted(&self, device_id: &str, usb_class: Option<u8>) -> bool {
        let device_upper = device_id.to_uppercase();

        // 1. Explicit Hardware ID / Device Path Blacklist check
        for blocked in &self.blocked_device_ids {
            let pattern = blocked.to_uppercase();
            if Self::pattern_matches(&device_upper, &pattern) {
                return false;
            }
        }

        // 2. Explicit Hardware ID Whitelist check (overrides general class restrictions)
        for allowed in &self.allowed_device_ids {
            let pattern = allowed.to_uppercase();
            if Self::pattern_matches(&device_upper, &pattern) {
                return true;
            }
        }

        // 3. Class-based evaluation (explicit blocklists always take precedence)
        if let Some(cls) = usb_class {
            if cls == USB_CLASS_MASS_STORAGE && self.block_usb_storage {
                return false;
            }
            if self.blocked_usb_classes.contains(&cls) {
                return false;
            }
            if cls == USB_CLASS_HID && self.allow_hid_devices {
                return true;
            }
            if !self.allowed_usb_classes.is_empty() && !self.allowed_usb_classes.contains(&cls) {
                return false;
            }
        } else if self.block_usb_storage && device_upper.contains("USBSTOR") {
            return false;
        }

        true
    }

    fn pattern_matches(text: &str, pattern: &str) -> bool {
        if pattern.starts_with('*') && pattern.ends_with('*') && pattern.len() >= 2 {
            let inner = &pattern[1..pattern.len() - 1];
            text.contains(inner)
        } else if pattern.ends_with('*') {
            let prefix = &pattern[..pattern.len() - 1];
            text.starts_with(prefix)
        } else if pattern.starts_with('*') {
            let suffix = &pattern[1..];
            text.ends_with(suffix)
        } else {
            text == pattern || text.contains(pattern)
        }
    }
}
