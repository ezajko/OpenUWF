//! Abstracted Package Maintenance Runner (ADR-004)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};

use openuwf_protocol::{expand_system_path, MaintenanceConfig, OuwfError};

/// RAII guard that releases [`MaintenanceRunner::is_running`] when a run exits,
/// including early error returns and unwinds.
struct ActiveRunGuard<'a>(&'a AtomicBool);

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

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

    /// Triggers maintenance using the default simulation no-op executor.
    pub fn trigger_maintenance(&self, profile_name: &str) -> Result<(), OuwfError> {
        self.trigger_maintenance_with(profile_name, |_, _, _| Ok(()))
    }

    /// Triggers maintenance via an injected executor callback `(runner_path, profile, timeout_secs)`.
    ///
    /// Rejects concurrent re-entry with `STATUS_DEVICE_ALREADY_ATTACHED` (`0xC00000A2`).
    pub fn trigger_maintenance_with<F>(
        &self,
        profile_name: &str,
        executor: F,
    ) -> Result<(), OuwfError>
    where
        F: FnOnce(&str, &str, u64) -> Result<(), OuwfError>,
    {
        if self
            .is_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(OuwfError::IoctlFailed { status: 0xC00000A2 }); // STATUS_DEVICE_ALREADY_ATTACHED / busy
        }

        let _guard = ActiveRunGuard(&self.is_running);
        let runner_path = expand_system_path(&self.config.script_runner_path);
        executor(
            &runner_path,
            profile_name,
            self.config.execution_timeout_seconds,
        )
    }

    pub fn is_active(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }
}
