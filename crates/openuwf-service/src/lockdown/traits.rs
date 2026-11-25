//! Workstation Lockdown Engine Traits & Interfaces (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::path::PathBuf;

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::*;

/// Subdomain 1.1: Network Containment (WFP Firewall)
pub trait NetworkContainmentEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &NetworkPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Subdomain 1.2: Peripheral & Hardware Policy (PnP)
pub trait PeripheralControlEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &PeripheralPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Subdomain 1.3: Process Sentinel & Execution Control
pub trait ProcessSentinelEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &ExecutionPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Subdomain 1.4: Desktop Shell & User Input Containment
pub trait DesktopShellEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &DesktopPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Subdomain 1.5: Environmental & Hardware Privacy Guard
pub trait EnvironmentGuardEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &EnvironmentPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Subdomain 1.6: Ephemeral Workspace Ingress & Egress
pub trait WorkspaceManager: Send + Sync {
    fn initialize_scratchpad(&self, policy: &WorkspacePolicy) -> Result<PathBuf, LockdownError>;
    fn package_and_submit(&self, policy: &WorkspacePolicy) -> Result<String, LockdownError>;
    fn purge_scratchpad(&self, policy: &WorkspacePolicy) -> Result<(), LockdownError>;
}

/// Subdomain 1.7: System Update Containment (Windows Update, BITS, DoSvc)
pub trait UpdateContainmentEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &UpdatePolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

/// Pre-Flight Compliance Verification
pub trait PreFlightChecker: Send + Sync {
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError>;
}

/// Master Coordinator orchestrating all subdomains
pub trait LockdownCoordinator: Send + Sync {
    fn current_state(&self) -> LockdownState;
    fn active_profile(&self) -> Option<LockdownProfile>;
    fn apply_profile(&mut self, profile: LockdownProfile) -> Result<(), LockdownError>;
    fn release(&mut self, auth_token: Option<&str>) -> Result<(), LockdownError>;
    fn break_glass(&mut self, secret: &str) -> Result<(), LockdownError>;
    fn tick(&mut self, current_time_utc: u64) -> Result<SessionTickOutcome, LockdownError>;
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError>;
    fn violations(&self) -> Vec<SessionViolation>;
}
