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

#[test]
fn test_auth_lockout_resets_after_expiry_and_token_cap() {
    use openuwf_protocol::config::AuthConfig;
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
    use openuwf_protocol::OuwfError;
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::dispatcher::IpcDispatcher;
    use openuwf_service::maintenance::MaintenanceRunner;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    let mut auth = AuthConfig::default();
    auth.max_failed_attempts = 2;
    auth.lockout_duration_seconds = 0; // Immediate expiry for deterministic test
    auth.session_ttl_seconds = 60;

    let pass_hash: [u8; 32] = Sha256::digest(b"secret").into();
    let bad_hash: [u8; 32] = Sha256::digest(b"wrong").into();

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(
        openuwf_protocol::config::MaintenanceConfig::default(),
    ));
    let dispatcher =
        IpcDispatcher::new(backend, maintenance, auth).with_passphrase_hash(Some(pass_hash));

    // 1st failure -> AuthenticationFailed
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::Authenticate {
            token_hash: bad_hash
        }),
        Err(OuwfError::AuthenticationFailed)
    ));
    // 2nd failure -> AccountLockedOut (lockout_duration_seconds == 0, so already expired)
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::Authenticate {
            token_hash: bad_hash
        }),
        Err(OuwfError::AccountLockedOut)
    ));
    // Next failure after expiry must start fresh at attempt 1 (AuthenticationFailed, NOT immediate AccountLockedOut)
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::Authenticate {
            token_hash: bad_hash
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Valid auth succeeds
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::Authenticate {
            token_hash: pass_hash
        }),
        Ok(IpcResponse::Authenticated { .. })
    ));
}

#[test]
fn test_replay_guard_no_nonce_burn_on_bad_sig_and_evicts_expired() {
    use openuwf_protocol::config::{MtlsConfig, TelemetryConfig};
    use openuwf_protocol::telemetry::{RemoteFleetCommand, SignedCommandEnvelope};
    use openuwf_protocol::OuwfError;
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::telemetry::{
        ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard,
        UdpTelemetryBeacon,
    };
    use std::sync::Arc;

    let guard = ReplayGuard::new(10);
    assert!(guard.validate(100, 42, 105).is_ok());
    // Replay within window fails
    assert!(matches!(
        guard.validate(100, 42, 105),
        Err(OuwfError::AuthenticationFailed)
    ));
    // After skew window elapses, nonce 42 was evicted and may be reused with fresh timestamp
    assert!(guard.validate(120, 42, 120).is_ok());

    // Tampered signature must NOT burn nonce 99
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("host"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:55"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;
    let verifier = KeyedSha256Verifier::new(b"fleet-key".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"fleet-key".to_vec())),
        backend,
        coord,
        beacon,
    );

    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: 1000,
        nonce: 99,
        signer_key_id: String::from("k1"),
        signature_hex: String::from("0000bad"),
    };
    let cert = ClientCertIdentity {
        common_name: String::from("admin"),
        fingerprint_sha256: String::from("fp"),
    };
    assert!(matches!(
        server.handle_envelope(Some(&cert), &env, 1000),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Legitimate signed envelope with the same nonce 99 must still succeed
    verifier.sign(&mut env);
    assert!(server.handle_envelope(Some(&cert), &env, 1000).is_ok());
}

#[test]
fn test_peripheral_rejected_monitor_does_not_leak_and_process_none_bypass_blocked() {
    use openuwf_protocol::lockdown::{
        DisplayTopologyPolicy, ExecutionContainmentMode, ExecutionPolicy, MonitoredBinary,
        PeripheralPolicy,
    };
    use openuwf_service::lockdown::peripheral::{DisplayMonitorInfo, PnpPeripheralControlEngine};
    use openuwf_service::lockdown::process::ProcessSentinel;
    use openuwf_service::lockdown::{PeripheralControlEngine, ProcessSentinelEngine};

    let mut engine = PnpPeripheralControlEngine::new();
    let mut p_policy = PeripheralPolicy::default();
    p_policy.display_policy = DisplayTopologyPolicy::EnforceSingleDisplay;
    engine.apply_policy(&p_policy).unwrap();

    // Register primary monitor -> accepted
    assert!(engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("DISPLAY1"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: true,
            is_capture_device: false,
        })
        .unwrap());

    // Capture card -> rejected AND must NOT remain in connected_monitors
    assert!(!engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("Elgato Capture"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: false,
            is_capture_device: true,
        })
        .unwrap());
    assert_eq!(engine.query_status().connected_monitors_count, 1);

    // Secondary monitor -> rejected AND must NOT remain in connected_monitors
    assert!(!engine
        .register_monitor(DisplayMonitorInfo {
            device_name: String::from("DISPLAY2"),
            resolution_width: 1920,
            resolution_height: 1080,
            is_primary: false,
            is_capture_device: false,
        })
        .unwrap());
    assert_eq!(engine.query_status().connected_monitors_count, 1);

    // ProcessSentinel: Allowlist entry requiring path_pattern & sha256 must NOT match None
    let mut sentinel = ProcessSentinel::new();
    let mut exec = ExecutionPolicy::default();
    exec.mode = ExecutionContainmentMode::AllowlistOnly;
    exec.binaries.push(MonitoredBinary {
        executable_name: String::from("exam.exe"),
        path_pattern: Some(String::from(r"C:\Program Files\Exam\*")),
        expected_sha256: Some(String::from("deadbeef")),
        description: String::from("Exam Client"),
    });
    sentinel.apply_policy(&exec).unwrap();

    assert!(!sentinel.evaluate_process("exam.exe", None, None));
    assert!(!sentinel.evaluate_process("exam.exe", Some(r"C:\Program Files\Exam\exam.exe"), None));
    assert!(sentinel.evaluate_process(
        "exam.exe",
        Some(r"C:\Program Files\Exam\exam.exe"),
        Some("DEADBEEF")
    ));
}

#[test]
fn test_watchdog_nan_and_mock_backend_invalid_drive_no_panic() {
    use openuwf_protocol::config::{OverlayConfig, WatchdogConfig};
    use openuwf_protocol::OuwfError;
    use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
    use openuwf_service::watchdog::{OverlayWatchdog, WatchdogAction};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let backend = Arc::new(MockWriteFilterBackend::default());
    assert!(matches!(
        backend.protect_volume('1'),
        Err(OuwfError::InvalidVolume('1'))
    ));

    backend.overlay_telemetry.write().unwrap().usage_percentage = f32::NAN;
    let wd = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::WarningToast { .. }
    ));
}
