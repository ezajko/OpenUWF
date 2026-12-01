//! Unit and Integration Tests for Lockdown Coordinator and Service Dispatcher
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::{Arc, Mutex};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
use openuwf_protocol::lockdown::*;
use openuwf_protocol::{AuthConfig, MaintenanceConfig};

use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::lockdown::mock::*;
use openuwf_service::lockdown::traits::*;
use openuwf_service::lockdown::StandardLockdownCoordinator;
use openuwf_service::maintenance::MaintenanceRunner;
use openuwf_service::IpcDispatcher;

fn create_test_coordinator() -> StandardLockdownCoordinator {
    StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )
}

#[test]
fn test_coordinator_lifecycle_nominal_path() {
    let mut coordinator = create_test_coordinator();
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);

    let mut profile = LockdownProfile::default();
    profile.name = String::from("biology-midterm");
    profile.session.duration_minutes = 90;

    // Apply profile
    assert!(coordinator.apply_profile(profile.clone()).is_ok());

    let state = coordinator.current_state();
    assert!(state.is_locked());
    assert_eq!(state.active_profile_name(), Some("biology-midterm"));
    assert_eq!(
        coordinator.active_profile().unwrap().name,
        "biology-midterm"
    );

    // Applying again while locked must fail with IllegalStateTransition
    assert!(matches!(
        coordinator.apply_profile(profile),
        Err(LockdownError::IllegalStateTransition { .. })
    ));

    // Release lockdown
    assert!(coordinator.release(None).is_ok());
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);
    assert_eq!(coordinator.active_profile(), None);
}

#[test]
fn test_coordinator_preflight_failure_aborts_application() {
    let pre_flight = MockPreFlightChecker::default();
    pre_flight
        .force_failure
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let mut coordinator = StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(pre_flight),
    );

    let profile = LockdownProfile::default();
    let result = coordinator.apply_profile(profile);
    assert!(matches!(result, Err(LockdownError::PreFlightFailed(1))));
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);
}

#[test]
fn test_coordinator_subdomain_enforcement_failure_rolls_back() {
    let net = MockNetworkEngine::default();
    net.fail_next
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let mut coordinator = StandardLockdownCoordinator::new(
        Box::new(net),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    );

    let profile = LockdownProfile::default();
    let result = coordinator.apply_profile(profile);
    assert!(matches!(
        result,
        Err(LockdownError::EnforcementFailed(_, _))
    ));
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);
}

#[test]
fn test_coordinator_break_glass_authorization() {
    let mut coordinator = create_test_coordinator();

    let mut profile = LockdownProfile::default();
    profile.name = String::from("exam-locked");
    profile.session.break_glass_secret = Some(String::from("PIN-9988"));

    assert!(coordinator.apply_profile(profile).is_ok());

    // Wrong secret rejected
    let bad_auth = coordinator.break_glass("WRONG-PIN");
    assert!(matches!(bad_auth, Err(LockdownError::Unauthorized)));
    assert_eq!(coordinator.violations().len(), 1);
    assert_eq!(coordinator.violations()[0].action_taken, "REJECT");

    // Correct secret succeeds
    let ok_auth = coordinator.break_glass("PIN-9988");
    assert!(ok_auth.is_ok());

    match coordinator.current_state() {
        LockdownState::BreakGlass { profile_name, .. } => {
            assert_eq!(profile_name, "exam-locked");
        }
        other => panic!("Expected BreakGlass state, got {:?}", other),
    }
}

#[test]
fn test_coordinator_timer_ticks_and_expiration() {
    let mut coordinator = create_test_coordinator();

    let mut profile = LockdownProfile::default();
    profile.name = String::from("timed-exam");
    profile.session.duration_minutes = 60;
    profile.session.warning_milestones_minutes = vec![15, 5, 1];

    assert!(coordinator.apply_profile(profile).is_ok());

    let (started, expires) = match coordinator.current_state() {
        LockdownState::Locked {
            started_at_utc,
            expires_at_utc: Some(expires_at),
            ..
        } => (started_at_utc, expires_at),
        _ => panic!("Expected locked with timer"),
    };

    assert_eq!(expires - started, 3600);

    // Tick at 15 minutes left (expires - 15 * 60)
    let outcome_15 = coordinator.tick(expires - 900).unwrap();
    assert_eq!(
        outcome_15,
        SessionTickOutcome::WarningMilestone {
            minutes_remaining: 15
        }
    );

    // Repeated tick in same minute should return NoChange (no spam)
    let outcome_repeat = coordinator.tick(expires - 899).unwrap();
    assert_eq!(outcome_repeat, SessionTickOutcome::NoChange);

    // Tick past expiration
    let outcome_expired = coordinator.tick(expires + 1).unwrap();
    assert_eq!(outcome_expired, SessionTickOutcome::SessionExpired);
    match coordinator.current_state() {
        LockdownState::Terminating { profile_name, .. } => {
            assert_eq!(profile_name, "timed-exam");
        }
        other => panic!("Expected Terminating state, got {:?}", other),
    }
}

#[test]
fn test_ipc_dispatcher_with_lockdown() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let coordinator = Arc::new(Mutex::new(create_test_coordinator()));

    let mut auth = AuthConfig::default();
    auth.allow_elevated_admin_bypass = true;
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth).with_lockdown(coordinator);

    // Query initial status
    let status_resp = dispatcher
        .dispatch(&IpcRequest::QueryLockdownStatus)
        .unwrap();
    match status_resp {
        IpcResponse::LockdownStatus {
            state,
            active_profile,
            ..
        } => {
            assert_eq!(state, LockdownState::Unlocked);
            assert_eq!(active_profile, None);
        }
        other => panic!("Expected LockdownStatus, got {:?}", other),
    }

    // Check pre-flight
    let profile = LockdownProfile::default();
    let preflight_resp = dispatcher
        .dispatch(&IpcRequest::CheckPreFlight {
            profile: profile.clone(),
        })
        .unwrap();
    match preflight_resp {
        IpcResponse::PreFlightReport(report) => {
            assert!(report.is_ready);
        }
        other => panic!("Expected PreFlightReport, got {:?}", other),
    }

    // Apply profile (via elevated admin bypass)
    let apply_resp = dispatcher
        .dispatch_with_elevation(&IpcRequest::ApplyLockdownProfile { profile }, true)
        .unwrap();
    assert_eq!(apply_resp, IpcResponse::Success);

    // Release
    let release_resp = dispatcher
        .dispatch_with_elevation(&IpcRequest::ReleaseLockdown { auth_token: None }, true)
        .unwrap();
    assert_eq!(release_resp, IpcResponse::Success);
}

#[test]
fn test_coordinator_break_glass_disabled_when_none() {
    let mut coordinator = create_test_coordinator();
    let mut profile = LockdownProfile::default();
    profile.session.break_glass_secret = None;

    coordinator.apply_profile(profile).unwrap();

    // Must NOT allow arbitrary secrets when break_glass_secret is None
    let res = coordinator.break_glass("anything");
    assert!(matches!(res, Err(LockdownError::Unauthorized)));
    assert!(coordinator.current_state().is_locked());
}

#[test]
fn test_coordinator_terminating_clears_policies_and_allows_release() {
    let mut coordinator = create_test_coordinator();
    let mut profile = LockdownProfile::default();
    profile.session.duration_minutes = 30;
    profile.workspace.enabled = true;
    profile.workspace.purge_on_exit = true;

    coordinator.apply_profile(profile).unwrap();
    let expires_at = match coordinator.current_state() {
        LockdownState::Locked {
            expires_at_utc: Some(exp),
            ..
        } => exp,
        other => panic!("Expected Locked with expiry, got {:?}", other),
    };

    // Expire the session
    let outcome = coordinator.tick(expires_at + 1).unwrap();
    assert_eq!(outcome, SessionTickOutcome::SessionExpired);
    assert!(matches!(
        coordinator.current_state(),
        LockdownState::Terminating { .. }
    ));

    // Finalizing via release() from Terminating must succeed cleanly
    assert!(coordinator.release(None).is_ok());
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);
}
