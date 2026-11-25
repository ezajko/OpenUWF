//! Edge-Case, Rollback & Boundary Tests for openuwf-service
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::{Arc, Mutex};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{
    LockdownProfile, LockdownState, NetworkPolicy, SessionTickOutcome, TrafficFilterMode,
};
use openuwf_protocol::{
    MtlsConfig, OuwfError, RemoteFleetCommand, SignedCommandEnvelope, TelemetryConfig,
};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::lockdown::{
    LockdownCoordinator, MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine,
    MockPeripheralEngine, MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine,
    MockWorkspaceManager, StandardLockdownCoordinator, WfpNetworkContainmentEngine,
};
use openuwf_service::{
    ClientCertIdentity, ConfigStore, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard,
    UdpTelemetryBeacon,
};

fn make_coordinator() -> StandardLockdownCoordinator {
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
fn test_coordinator_illegal_state_transitions_and_indefinite_ticks() {
    let mut coord = make_coordinator();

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
    let mut coord = make_coordinator();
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
fn test_mtls_empty_cn_allowlist_and_future_skew_rejected() {
    let guard = ReplayGuard::new(60);
    let now = 1_700_000_000;
    // Future skew > 60s rejected
    assert!(matches!(
        guard.validate(now + 120, 99, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = true;
    mtls.allowed_client_common_names.clear(); // Empty allowlist must deny all certs

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("HOST"),
        String::from("127.0.0.1"),
        String::from("00:00:00:00:00:00"),
    ));
    let verifier = KeyedSha256Verifier::new(b"key".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"key".to_vec())),
        backend,
        coord,
        beacon,
    );

    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: now,
        nonce: 1,
        signer_key_id: String::from("k1"),
        signature_hex: String::new(),
    };
    verifier.sign(&mut env);

    let cert = ClientCertIdentity {
        common_name: String::from("any-client"),
        fingerprint_sha256: String::from("aa"),
    };
    assert!(matches!(
        server.handle_envelope(Some(&cert), &env, now),
        Err(OuwfError::AuthenticationFailed)
    ));
}

#[test]
fn test_wfp_block_blacklisted_mode_compilation() {
    let engine = WfpNetworkContainmentEngine::new();
    let mut net = NetworkPolicy::default();
    net.mode = TrafficFilterMode::BlockBlacklisted;
    net.blocked_hosts.push(String::from("bad.example.com"));
    assert!(engine.compile_rules(&net).is_ok());
}

#[test]
fn test_config_store_env_var_fallback() {
    let old = std::env::var("OUWF_CONFIG_PATH").ok();
    std::env::set_var("OUWF_CONFIG_PATH", "   ");
    let resolved = ConfigStore::resolve_path(None);
    assert!(resolved.to_string_lossy().contains("config.toml"));

    if let Some(prev) = old {
        std::env::set_var("OUWF_CONFIG_PATH", prev);
    } else {
        std::env::remove_var("OUWF_CONFIG_PATH");
    }
}
