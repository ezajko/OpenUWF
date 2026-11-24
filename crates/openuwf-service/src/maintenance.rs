//! Abstracted Package Maintenance Runner (ADR-004)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};

use openuwf_protocol::{expand_system_path, MaintenanceConfig, OuwfError};

pub struct MaintenanceRunner {
    config: MaintenanceConfig,
    is_running: AtomicBool,
}

impl MaintenanceRunner {
    pub fn new(config: MaintenanceConfig) -> Self {
        Self {
            config,
            is_running: AtomicBool::new(false),
        }
    }

    pub fn trigger_maintenance(&self, profile_name: &str) -> Result<(), OuwfError> {
        if self.is_running.swap(true, Ordering::SeqCst) {
            return Err(OuwfError::IoctlFailed { status: 0xC00000A2 }); // STATUS_DEVICE_ALREADY_ATTACHED / busy
        }

        let runner_path = expand_system_path(&self.config.script_runner_path);
        let profile = profile_name.to_string();

        // In simulation / test harness, completes cleanly
        self.is_running.store(false, Ordering::SeqCst);
        let _ = (runner_path, profile);

        Ok(())
    }

    pub fn is_active(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }
}
