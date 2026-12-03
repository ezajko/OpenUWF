//! Subdomain 1.7: System Update Containment Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::UpdatePolicy;
use serde::{Deserialize, Serialize};

use super::traits::UpdateContainmentEngine;

/// Well-known Windows Update and background transfer service identifiers.
pub const SERVICE_WUAUSERV: &str = "wuauserv";
pub const SERVICE_USOSVC: &str = "UsoSvc";
pub const SERVICE_BITS: &str = "BITS";
pub const SERVICE_DOSVC: &str = "DoSvc";
pub const SERVICE_WAASMEDICSVC: &str = "WaaSMedicSvc";

/// Windows Update and remediation scheduled tasks suppressed on Windows Pro/Home SKUs.
pub const TASK_UPDATE_ORCHESTRATOR: &str = r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan";
pub const TASK_WAASMEDIC: &str = r"\Microsoft\Windows\WaaSMedic\PerformRemediation";

/// Registry values enforced under HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU.
pub const REG_AU_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
pub const VAL_NO_AUTO_UPDATE: &str = "NoAutoUpdate";
pub const VAL_AU_OPTIONS: &str = "AUOptions";
pub const VAL_NO_AUTO_REBOOT_WITH_USERS: &str = "NoAutoRebootWithLoggedOnUsers";

/// Live telemetry and operational status of the System Update Containment Engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UpdateContainmentStatus {
    pub active: bool,
    pub windows_update_blocked: bool,
    pub bits_paused: bool,
    pub delivery_optimization_blocked: bool,
    pub reboot_notifications_suppressed: bool,
    pub suspended_services: Vec<String>,
    pub active_registry_overrides: Vec<(String, u32)>,
    #[serde(default)]
    pub suppressed_tasks: Vec<String>,
}

/// System Update Containment Engine controlling SCM services and Windows Update AU registry.
///
/// Prevents multi-gigabyte background update downloads from filling the write-filter overlay
/// and suppresses forced reboot prompts during locked sessions.
pub struct WindowsUpdateController {
    status: UpdateContainmentStatus,
    target_services: Vec<String>,
    target_tasks: Vec<String>,
    original_service_states: HashMap<String, String>,
}

impl Default for WindowsUpdateController {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsUpdateController {
    pub fn new() -> Self {
        Self {
            status: UpdateContainmentStatus::default(),
            target_services: vec![
                String::from(SERVICE_WUAUSERV),
                String::from(SERVICE_USOSVC),
                String::from(SERVICE_BITS),
                String::from(SERVICE_DOSVC),
            ],
            target_tasks: Vec::new(),
            original_service_states: HashMap::new(),
        }
    }

    /// Configures Home/Pro SKU hardening adding `WaaSMedicSvc` and UpdateOrchestrator/WaaSMedic scheduled tasks.
    pub fn with_home_sku_hardening() -> Self {
        Self {
            status: UpdateContainmentStatus::default(),
            target_services: vec![
                String::from(SERVICE_WUAUSERV),
                String::from(SERVICE_USOSVC),
                String::from(SERVICE_BITS),
                String::from(SERVICE_DOSVC),
                String::from(SERVICE_WAASMEDICSVC),
            ],
            target_tasks: vec![
                String::from(TASK_UPDATE_ORCHESTRATOR),
                String::from(TASK_WAASMEDIC),
            ],
            original_service_states: HashMap::new(),
        }
    }

    /// Configures custom service identifiers to prevent hardcoding.
    pub fn with_services(services: Vec<String>) -> Self {
        Self {
            status: UpdateContainmentStatus::default(),
            target_services: services,
            target_tasks: Vec::new(),
            original_service_states: HashMap::new(),
        }
    }

    /// Returns the live telemetry status of update containment.
    pub fn status(&self) -> &UpdateContainmentStatus {
        &self.status
    }

    /// Returns the list of managed background update services.
    pub fn target_services(&self) -> &[String] {
        &self.target_services
    }

    /// Enforces SCM service disablement and AU HKLM registry overrides for the currently active policy.
    pub fn enforce_live_update_containment(&self) -> Result<(), openuwf_protocol::OuwfError> {
        for service in &self.status.suspended_services {
            openuwf_win32::set_service_start_type(service, true)?;
        }
        for (value_name, value) in &self.status.active_registry_overrides {
            openuwf_win32::set_hklm_dword_value(REG_AU_PATH, value_name, *value)?;
        }
        Ok(())
    }

    /// Restores managed Windows Update services (`SERVICE_DEMAND_START`) and removes AU registry overrides.
    pub fn restore_live_update_containment(&self) -> Result<(), openuwf_protocol::OuwfError> {
        for service in &self.target_services {
            openuwf_win32::set_service_start_type(service, false)?;
        }
        for val in [
            VAL_NO_AUTO_UPDATE,
            VAL_AU_OPTIONS,
            VAL_NO_AUTO_REBOOT_WITH_USERS,
        ] {
            openuwf_win32::delete_hklm_value(REG_AU_PATH, val)?;
        }
        Ok(())
    }
}

impl UpdateContainmentEngine for WindowsUpdateController {
    fn apply_policy(&mut self, policy: &UpdatePolicy) -> Result<(), LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        let mut suspended = Vec::new();
        let mut reg_overrides = Vec::new();

        // 1. Service Control Manager (SCM) State Suspension
        let mut suppressed_tasks = Vec::new();
        if policy.block_windows_update {
            if self.target_services.contains(&SERVICE_WUAUSERV.to_string()) {
                suspended.push(String::from(SERVICE_WUAUSERV));
            }
            if self.target_services.contains(&SERVICE_USOSVC.to_string()) {
                suspended.push(String::from(SERVICE_USOSVC));
            }
            if self
                .target_services
                .contains(&SERVICE_WAASMEDICSVC.to_string())
            {
                suspended.push(String::from(SERVICE_WAASMEDICSVC));
            }
            suppressed_tasks.extend(self.target_tasks.iter().cloned());
        }

        if policy.pause_bits_service && self.target_services.contains(&SERVICE_BITS.to_string()) {
            suspended.push(String::from(SERVICE_BITS));
        }

        if policy.block_delivery_optimization
            && self.target_services.contains(&SERVICE_DOSVC.to_string())
        {
            suspended.push(String::from(SERVICE_DOSVC));
        }

        // 2. Windows Update AU Registry Policy Overrides
        if policy.suppress_reboot_notifications {
            reg_overrides.push((String::from(VAL_NO_AUTO_UPDATE), 1u32));
            reg_overrides.push((String::from(VAL_AU_OPTIONS), 1u32)); // 1 = Never check for updates
            reg_overrides.push((String::from(VAL_NO_AUTO_REBOOT_WITH_USERS), 1u32));
        }

        #[cfg(windows)]
        {
            // Under Windows, call Advapi32 OpenSCManager / ChangeServiceConfig
            // and RegCreateKeyExW / RegSetValueExW.
        }

        self.status = UpdateContainmentStatus {
            active: true,
            windows_update_blocked: policy.block_windows_update,
            bits_paused: policy.pause_bits_service,
            delivery_optimization_blocked: policy.block_delivery_optimization,
            reboot_notifications_suppressed: policy.suppress_reboot_notifications,
            suspended_services: suspended,
            active_registry_overrides: reg_overrides,
            suppressed_tasks,
        };

        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        #[cfg(windows)]
        {
            // Under Windows, restore original service start types and delete AU override keys.
        }

        self.status = UpdateContainmentStatus::default();
        self.original_service_states.clear();

        Ok(())
    }
}
