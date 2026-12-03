//! Lockdown Coordinator State Machine & Rollback Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use sha2::{Digest, Sha256};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{
    DesktopPolicy, LockdownProfile, LockdownState, SessionTickOutcome,
};
use openuwf_service::lockdown::mock::{
    MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine, MockPeripheralEngine,
    MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine, MockWorkspaceManager,
};
use openuwf_service::lockdown::traits::{DesktopShellEngine, LockdownCoordinator};
use openuwf_service::lockdown::StandardLockdownCoordinator;

use crate::common::create_test_coordinator;

#[test]
fn test_coordinator_lifecycle_nominal_path() {
    let mut coordinator = create_test_coordinator();
    assert_eq!(coordinator.current_state(), LockdownState::Unlocked);

    let mut profile = LockdownProfile {
        name: String::from("biology-midterm"),
        ..Default::default()
    };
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

    let mut profile = LockdownProfile {
        name: String::from("exam-locked"),
        ..Default::default()
    };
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

    let mut profile = LockdownProfile {
        name: String::from("timed-exam"),
        ..Default::default()
    };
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

#[test]
fn test_coordinator_illegal_state_transitions_and_indefinite_ticks() {
    let mut coord = create_test_coordinator();

    // Release & break-glass while Unlocked must fail
    assert!(matches!(
        coord.release(None),
        Err(LockdownError::IllegalStateTransition { .. })
    ));
    assert!(matches!(
        coord.break_glass("1234"),
        Err(LockdownError::IllegalStateTransition { .. })
    ));

    // Apply indefinite profile (duration_minutes = 0)
    let mut profile = LockdownProfile::default();
    profile.session.duration_minutes = 0;
    profile.session.warning_milestones_minutes.clear();
    coord.apply_profile(profile.clone()).unwrap();

    // Double apply while Locked must fail
    assert!(matches!(
        coord.apply_profile(profile),
        Err(LockdownError::IllegalStateTransition { .. })
    ));

    // Ticks on indefinite session never expire
    assert_eq!(coord.tick(u64::MAX).unwrap(), SessionTickOutcome::NoChange);
}

#[test]
fn test_coordinator_warning_milestone_fires_once() {
    let mut coord = create_test_coordinator();
    let mut profile = LockdownProfile::default();
    profile.session.duration_minutes = 30;
    profile.session.warning_milestones_minutes = vec![15, 5];

    coord.apply_profile(profile).unwrap();
    let expires_at = match coord.current_state() {
        LockdownState::Locked {
            expires_at_utc: Some(exp),
            ..
        } => exp,
        _ => panic!("Expected timed lock"),
    };

    // At 15 minutes left (900 seconds before expiry)
    let t1 = expires_at - 900;
    assert_eq!(
        coord.tick(t1).unwrap(),
        SessionTickOutcome::WarningMilestone {
            minutes_remaining: 15
        }
    );
    // Repeated tick inside same minute must NOT fire duplicate milestone
    assert_eq!(coord.tick(t1 + 10).unwrap(), SessionTickOutcome::NoChange);
}

#[test]
fn test_coordinator_rollback_on_mid_failure_and_sha256_break_glass() {
    struct FailingDesktopEngine;
    impl DesktopShellEngine for FailingDesktopEngine {
        fn apply_policy(&mut self, _policy: &DesktopPolicy) -> Result<(), LockdownError> {
            Err(LockdownError::EnforcementFailed(
                String::from("Desktop"),
                String::from("simulated failure"),
            ))
        }
        fn clear_policy(&mut self) -> Result<(), LockdownError> {
            Ok(())
        }
    }

    let mut coord = StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(FailingDesktopEngine),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    );

    let err = coord.apply_profile(LockdownProfile::default()).unwrap_err();
    assert!(matches!(err, LockdownError::EnforcementFailed(..)));
    assert_eq!(coord.current_state(), LockdownState::Unlocked);

    // SHA-256 hex digest break-glass verification
    let mut sha_coord = create_test_coordinator();
    let mut profile = LockdownProfile::default();
    let digest_hex = format!("{:x}", Sha256::digest(b"master-key"));
    profile.session.break_glass_secret = Some(digest_hex);
    sha_coord.apply_profile(profile).unwrap();
    assert!(sha_coord.break_glass("master-key").is_ok());
}

#[test]
fn test_coordinator_release_validates_auth_token() {
    let mut coord = create_test_coordinator();
    let mut profile = LockdownProfile::default();
    profile.session.break_glass_secret = Some(String::from("proctor-release-pin"));
    coord.apply_profile(profile).unwrap();

    assert!(matches!(
        coord.release(None),
        Err(LockdownError::Unauthorized)
    ));
    assert!(matches!(
        coord.release(Some("wrong-pin")),
        Err(LockdownError::Unauthorized)
    ));
    assert!(coord.current_state().is_locked());
    assert!(!coord.violations().is_empty());
    assert!(coord.release(Some("proctor-release-pin")).is_ok());
    assert_eq!(coord.current_state(), LockdownState::Unlocked);
}
