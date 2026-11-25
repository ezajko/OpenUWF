//! Pre-Flight Compliance Checker Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_service::lockdown::{PreFlightChecker, StandardPreFlightChecker};

#[test]
fn test_standard_preflight_checker_nominal_pass() {
    let checker = StandardPreFlightChecker::new();
    let profile = LockdownProfile::default();

    let report = checker.check_readiness(&profile).unwrap();
    assert!(report.is_ready);
    assert_eq!(report.profile_name, profile.name);
    assert_eq!(report.failed_checks().len(), 0);
    assert!(report.checks.len() >= 6);
}

#[test]
fn test_standard_preflight_checker_detects_invalid_allowlist() {
    let checker = StandardPreFlightChecker::new();
    let mut profile = LockdownProfile::default();

    // Mode is AllowlistOnly but binaries is empty -> invalid!
    profile.execution.mode = openuwf_protocol::lockdown::ExecutionContainmentMode::AllowlistOnly;
    profile.execution.binaries.clear();

    let report = checker.check_readiness(&profile).unwrap();
    assert!(!report.is_ready);
    let failed = report.failed_checks();
    assert!(failed
        .iter()
        .any(|c| c.name == "ProcessSentinelReadiness" || c.name == "ProfileSchemaValidation"));
}

#[test]
fn test_standard_preflight_checker_detects_invalid_workspace() {
    let checker = StandardPreFlightChecker::new();
    let mut profile = LockdownProfile::default();

    profile.workspace.enabled = true;
    profile.workspace.scratchpad_path_template = String::new(); // Invalid empty path

    let report = checker.check_readiness(&profile).unwrap();
    assert!(!report.is_ready);
    let failed = report.failed_checks();
    assert!(failed
        .iter()
        .any(|c| c.name == "WorkspacePathAccessibility" || c.name == "ProfileSchemaValidation"));
}
