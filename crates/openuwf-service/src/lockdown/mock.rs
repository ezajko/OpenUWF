//! Mock Subdomain Engines for Unit Testing & Cross-Platform Execution
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::*;

use super::traits::*;

#[derive(Debug, Default)]
pub struct MockNetworkEngine {
    pub applied_policy: Mutex<Option<NetworkPolicy>>,
    pub fail_next: AtomicBool,
}

impl NetworkContainmentEngine for MockNetworkEngine {
    fn apply_policy(&mut self, policy: &NetworkPolicy) -> Result<(), LockdownError> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(LockdownError::EnforcementFailed(
                String::from("NetworkContainment"),
                String::from("Simulated WFP failure"),
            ));
        }
        *super::lock_checked(&self.applied_policy, "NetworkContainment")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "NetworkContainment")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockPeripheralEngine {
    pub applied_policy: Mutex<Option<PeripheralPolicy>>,
}

impl PeripheralControlEngine for MockPeripheralEngine {
    fn apply_policy(&mut self, policy: &PeripheralPolicy) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Peripherals")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Peripherals")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockProcessSentinel {
    pub applied_policy: Mutex<Option<ExecutionPolicy>>,
}

impl ProcessSentinelEngine for MockProcessSentinel {
    fn apply_policy(&mut self, policy: &ExecutionPolicy) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Execution")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Execution")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockDesktopShell {
    pub applied_policy: Mutex<Option<DesktopPolicy>>,
}

impl DesktopShellEngine for MockDesktopShell {
    fn apply_policy(&mut self, policy: &DesktopPolicy) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Desktop")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Desktop")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockEnvironmentGuard {
    pub applied_policy: Mutex<Option<EnvironmentPolicy>>,
}

impl EnvironmentGuardEngine for MockEnvironmentGuard {
    fn apply_policy(&mut self, policy: &EnvironmentPolicy) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Environment")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Environment")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockWorkspaceManager {
    pub initialized: AtomicBool,
    pub purged: AtomicBool,
}

impl WorkspaceManager for MockWorkspaceManager {
    fn initialize_scratchpad(&self, policy: &WorkspacePolicy) -> Result<PathBuf, LockdownError> {
        self.initialized.store(true, Ordering::SeqCst);
        Ok(PathBuf::from(&policy.scratchpad_path_template))
    }

    fn package_and_submit(&self, _policy: &WorkspacePolicy) -> Result<String, LockdownError> {
        Ok(String::from("RECEIPT-MOCK-SHA256-12345"))
    }

    fn purge_scratchpad(&self, _policy: &WorkspacePolicy) -> Result<(), LockdownError> {
        self.purged.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockUpdateEngine {
    pub applied_policy: Mutex<Option<UpdatePolicy>>,
}

impl UpdateContainmentEngine for MockUpdateEngine {
    fn apply_policy(&mut self, policy: &UpdatePolicy) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Updates")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.applied_policy, "Updates")? = None;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockPreFlightChecker {
    pub force_failure: AtomicBool,
}

impl PreFlightChecker for MockPreFlightChecker {
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError> {
        let is_failed = self.force_failure.load(Ordering::SeqCst);
        let checks = vec![
            PreFlightCheckItem {
                name: String::from("WriteFilterState"),
                passed: !is_failed,
                message: if !is_failed {
                    String::from("System is FROZEN")
                } else {
                    String::from("System is THAWED")
                },
            },
            PreFlightCheckItem {
                name: String::from("DisplayTopology"),
                passed: true,
                message: String::from("Single display verified"),
            },
        ];

        Ok(PreFlightReport::new(
            profile.name.clone(),
            checks,
            1700000000,
        ))
    }
}
