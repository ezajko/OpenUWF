//! Peripheral & Hardware Policy Control Engine (PnP & Display Topology)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Enforces USB mass storage blocking, hardware ID whitelisting/blacklisting,
//! single-display enforcement, capture card suppression, and peripheral audit logging.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{DisplayTopologyPolicy, PeripheralPolicy, SessionViolation};

use super::traits::PeripheralControlEngine;

/// Known capture card and dummy display plug device signatures.
pub const SUSPICIOUS_CAPTURE_CARD_SIGNATURES: &[&str] = &[
    "ELGATO",
    "CAM LINK",
    "AVERMEDIA",
    "MS2109",
    "USB3.0 CAPTURE",
    "HDMI TO USB",
    "VIRTUAL DISPLAY",
    "DUMMY PLUG",
];

/// Information regarding an attached physical or virtual PnP device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDeviceInfo {
    pub device_id: String,
    pub friendly_name: String,
    pub usb_class: Option<u8>,
    pub is_removable: bool,
}

/// Information regarding an attached display monitor or video sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayMonitorInfo {
    pub device_name: String,
    pub resolution_width: u32,
    pub resolution_height: u32,
    pub is_primary: bool,
    pub is_capture_device: bool,
}

/// Operational status of the Peripheral Control Engine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeripheralEngineStatus {
    pub is_active: bool,
    pub block_usb_storage: bool,
    pub display_policy: DisplayTopologyPolicy,
    pub connected_devices_count: usize,
    pub blocked_devices_count: usize,
    pub connected_monitors_count: usize,
}

/// Concrete implementation of the Peripheral Control Engine.
pub struct PnpPeripheralControlEngine {
    policy: Mutex<Option<PeripheralPolicy>>,
    connected_devices: Mutex<Vec<PnpDeviceInfo>>,
    connected_monitors: Mutex<Vec<DisplayMonitorInfo>>,
    violations: Mutex<Vec<SessionViolation>>,
}

impl Default for PnpPeripheralControlEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PnpPeripheralControlEngine {
    pub fn new() -> Self {
        Self {
            policy: Mutex::new(None),
            connected_devices: Mutex::new(Vec::new()),
            connected_monitors: Mutex::new(Vec::new()),
            violations: Mutex::new(Vec::new()),
        }
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Queries live peripheral engine status.
    pub fn query_status(&self) -> PeripheralEngineStatus {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let devices = super::lock_unpoisoned(&self.connected_devices);
        let monitors = super::lock_unpoisoned(&self.connected_monitors);

        let (is_active, block_usb_storage, display_policy) = match &*policy_guard {
            Some(p) => (true, p.block_usb_storage, p.display_policy),
            None => (false, false, DisplayTopologyPolicy::AllowAny),
        };

        let blocked_count = match &*policy_guard {
            Some(p) => devices
                .iter()
                .filter(|d| !p.is_device_permitted(&d.device_id, d.usb_class))
                .count(),
            None => 0,
        };

        PeripheralEngineStatus {
            is_active,
            block_usb_storage,
            display_policy,
            connected_devices_count: devices.len(),
            blocked_devices_count: blocked_count,
            connected_monitors_count: monitors.len(),
        }
    }

    /// Records or updates an attached PnP device, evaluating policy adherence.
    pub fn attach_device(&self, device: PnpDeviceInfo) -> bool {
        let is_allowed = {
            let policy_guard = super::lock_unpoisoned(&self.policy);
            match &*policy_guard {
                Some(p) => p.is_device_permitted(&device.device_id, device.usb_class),
                None => true,
            }
        };

        if !is_allowed {
            super::lock_unpoisoned(&self.violations).push(SessionViolation {
                timestamp_utc: Self::current_timestamp(),
                subdomain: String::from("Peripherals"),
                target: device.device_id.clone(),
                action_taken: String::from("BLOCK_PNP_DEVICE"),
                details: format!(
                    "Unauthorized peripheral device blocked: '{}' (USB Class: {:?})",
                    device.friendly_name, device.usb_class
                ),
            });
        }

        let mut devices = super::lock_unpoisoned(&self.connected_devices);
        devices.retain(|d| d.device_id != device.device_id);
        devices.push(device);

        is_allowed
    }

    /// Removes a detached PnP device from tracking.
    pub fn detach_device(&self, device_id: &str) {
        super::lock_unpoisoned(&self.connected_devices).retain(|d| d.device_id != device_id);
    }

    /// Registers a display monitor and validates topology against display policy.
    pub fn register_monitor(&self, monitor: DisplayMonitorInfo) -> Result<bool, LockdownError> {
        let policy_guard = super::lock_checked(&self.policy, "Peripherals")?;
        let is_capture = Self::is_suspicious_capture_card(&monitor.device_name);

        let mut monitor_entry = monitor;
        if is_capture {
            monitor_entry.is_capture_device = true;
        }

        let mut monitors = super::lock_checked(&self.connected_monitors, "Peripherals")?;
        monitors.retain(|m| m.device_name != monitor_entry.device_name);

        if let Some(p) = &*policy_guard {
            if is_capture {
                super::lock_unpoisoned(&self.violations).push(SessionViolation {
                    timestamp_utc: Self::current_timestamp(),
                    subdomain: String::from("Peripherals"),
                    target: monitor_entry.device_name.clone(),
                    action_taken: String::from("REJECT_CAPTURE_CARD"),
                    details: String::from("HDMI video capture card or dummy display plug detected"),
                });
                return Ok(false);
            }

            if p.display_policy == DisplayTopologyPolicy::EnforceSingleDisplay
                && !monitors.is_empty()
            {
                let count = monitors.len() + 1;
                super::lock_unpoisoned(&self.violations).push(SessionViolation {
                    timestamp_utc: Self::current_timestamp(),
                    subdomain: String::from("Peripherals"),
                    target: format!("MonitorsCount:{}", count),
                    action_taken: String::from("VIOLATION_SECONDARY_DISPLAY"),
                    details: format!(
                        "Multiple monitors connected ({}) while EnforceSingleDisplay is active",
                        count
                    ),
                });
                return Ok(false);
            }
        }

        monitors.push(monitor_entry);
        Ok(true)
    }

    /// Clears tracked display monitors.
    pub fn clear_monitors(&self) {
        super::lock_unpoisoned(&self.connected_monitors).clear();
    }

    /// Retrieves all security violations recorded by the peripheral engine.
    pub fn violations(&self) -> Vec<SessionViolation> {
        super::lock_unpoisoned(&self.violations).clone()
    }

    pub fn is_suspicious_capture_card(device_name: &str) -> bool {
        let name_upper = device_name.to_uppercase();
        SUSPICIOUS_CAPTURE_CARD_SIGNATURES
            .iter()
            .any(|&sig| name_upper.contains(sig))
    }

    /// Disables or enables a physical PnP device instance via `CM_Disable_DevNode`/`CM_Enable_DevNode`.
    pub fn enforce_live_device_block(
        &self,
        device_instance_id: &str,
        block: bool,
    ) -> Result<(), openuwf_protocol::OuwfError> {
        openuwf_win32::set_pnp_device_enabled(device_instance_id, !block)
    }

    /// Forces single internal display topology via Win32 `SetDisplayConfig`.
    pub fn enforce_live_single_display(&self) -> Result<(), openuwf_protocol::OuwfError> {
        openuwf_win32::enforce_internal_single_display()
    }
}

impl PeripheralControlEngine for PnpPeripheralControlEngine {
    fn apply_policy(&mut self, policy: &PeripheralPolicy) -> Result<(), LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        // 1. Evaluate already connected devices against the new policy
        let devices = super::lock_checked(&self.connected_devices, "Peripherals")?;
        for dev in devices.iter() {
            if !policy.is_device_permitted(&dev.device_id, dev.usb_class) {
                super::lock_unpoisoned(&self.violations).push(SessionViolation {
                    timestamp_utc: Self::current_timestamp(),
                    subdomain: String::from("Peripherals"),
                    target: dev.device_id.clone(),
                    action_taken: String::from("BLOCK_EXISTING_DEVICE"),
                    details: format!(
                        "Pre-existing device violated applied policy: '{}'",
                        dev.friendly_name
                    ),
                });
            }
        }

        // 2. Evaluate already connected monitors
        let monitors = super::lock_checked(&self.connected_monitors, "Peripherals")?;
        if policy.display_policy == DisplayTopologyPolicy::EnforceSingleDisplay
            && monitors.len() > 1
        {
            super::lock_unpoisoned(&self.violations).push(SessionViolation {
                timestamp_utc: Self::current_timestamp(),
                subdomain: String::from("Peripherals"),
                target: format!("Monitors:{}", monitors.len()),
                action_taken: String::from("VIOLATION_DISPLAY_TOPOLOGY"),
                details: format!(
                    "Pre-existing multi-monitor setup ({} screens) rejected under EnforceSingleDisplay",
                    monitors.len()
                ),
            });
        }

        *super::lock_checked(&self.policy, "Peripherals")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.policy, "Peripherals")? = None;
        Ok(())
    }
}
