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
    mtls.transport_mode = openuwf_protocol::config::FleetTransportMode::Mtls;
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
    use openuwf_protocol::{compute_challenge_proof, OuwfError, MIN_PBKDF2_ITERATIONS};
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::dispatcher::IpcDispatcher;
    use openuwf_service::maintenance::MaintenanceRunner;
    use std::sync::Arc;

    let mut auth = AuthConfig::default();
    auth.max_failed_attempts = 2;
    auth.lockout_duration_seconds = 0; // Immediate expiry for deterministic test
    auth.session_ttl_seconds = 60;
    auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(
        openuwf_protocol::config::MaintenanceConfig::default(),
    ));
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth)
        .with_passphrase("secret", [0x77; 16])
        .unwrap();

    // 1st failure -> AuthenticationFailed
    let (n1, s1, i1) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let bad_mac1 = compute_challenge_proof("wrong", &n1, &s1, i1);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n1,
            response_mac: bad_mac1
        }),
        Err(OuwfError::AuthenticationFailed)
    ));
    // 2nd failure -> AccountLockedOut (lockout_duration_seconds == 0, so already expired)
    let (n2, s2, i2) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let bad_mac2 = compute_challenge_proof("wrong", &n2, &s2, i2);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n2,
            response_mac: bad_mac2
        }),
        Err(OuwfError::AccountLockedOut)
    ));
    // Next failure after expiry must start fresh at attempt 1 (AuthenticationFailed, NOT immediate AccountLockedOut)
    let (n3, s3, i3) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let bad_mac3 = compute_challenge_proof("wrong", &n3, &s3, i3);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n3,
            response_mac: bad_mac3
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Valid auth succeeds
    let (n4, s4, i4) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let ok_mac = compute_challenge_proof("secret", &n4, &s4, i4);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n4,
            response_mac: ok_mac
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

#[test]
fn test_dispatcher_full_command_coverage_and_zero_ttl_token() {
    use openuwf_protocol::config::{AuthConfig, MaintenanceConfig};
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
    use openuwf_protocol::{compute_challenge_proof, MIN_PBKDF2_ITERATIONS};
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::dispatcher::IpcDispatcher;
    use openuwf_service::maintenance::MaintenanceRunner;
    use std::sync::Arc;

    let mut auth = AuthConfig::default();
    auth.session_ttl_seconds = 0;
    auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend.clone(), maintenance.clone(), auth)
        .with_passphrase("cov-pass", [0x99; 16])
        .unwrap();

    // Zero TTL token expires immediately
    let (nonce0, salt0, iters0) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let mac0 = compute_challenge_proof("cov-pass", &nonce0, &salt0, iters0);
    if let Ok(IpcResponse::Authenticated { session_token, .. }) =
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: nonce0,
            response_mac: mac0,
        })
    {
        assert!(!dispatcher.validate_token(&session_token));
    } else {
        panic!("expected Authenticated");
    }

    // Exercise all remaining dispatch variants via elevated bypass
    let mut bypass_auth = AuthConfig::default();
    bypass_auth.allow_elevated_admin_bypass = true;
    let bypass_dispatcher = IpcDispatcher::new(backend, maintenance, bypass_auth);

    assert!(matches!(
        bypass_dispatcher.dispatch(&IpcRequest::GetOverlayTelemetry),
        Ok(IpcResponse::OverlayTelemetry(_))
    ));
    assert!(matches!(
        bypass_dispatcher
            .dispatch_with_elevation(&IpcRequest::ProtectVolume { drive_letter: 'D' }, true),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher
            .dispatch_with_elevation(&IpcRequest::UnprotectVolume { drive_letter: 'D' }, true),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher.dispatch_with_elevation(
            &IpcRequest::CommitFile {
                file_path: String::from(r"C:\Temp\a.txt")
            },
            true
        ),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher.dispatch_with_elevation(
            &IpcRequest::AddExclusion {
                path: String::from(r"C:\Temp")
            },
            true
        ),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher.dispatch_with_elevation(
            &IpcRequest::RemoveExclusion {
                path: String::from(r"C:\Temp")
            },
            true
        ),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher.dispatch_with_elevation(
            &IpcRequest::TriggerMaintenance {
                profile_name: String::from("default")
            },
            true
        ),
        Ok(IpcResponse::Success)
    ));
    assert!(matches!(
        bypass_dispatcher.dispatch(&IpcRequest::BreakGlassLockdown {
            secret: String::from("1234")
        }),
        Ok(IpcResponse::Success)
    ));
}

#[test]
fn test_service_lifecycle_and_coordinator_rollback_on_mid_failure() {
    use openuwf_protocol::config::OpenUwfConfig;
    use openuwf_protocol::error::LockdownError;
    use openuwf_protocol::lockdown::{DesktopPolicy, LockdownProfile, LockdownState};
    use openuwf_service::lockdown::{
        DesktopShellEngine, LockdownCoordinator, MockEnvironmentGuard, MockNetworkEngine,
        MockPeripheralEngine, MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine,
        MockWorkspaceManager, StandardLockdownCoordinator,
    };
    use openuwf_service::service::OpenUwfService;
    use sha2::{Digest, Sha256};

    let svc = OpenUwfService::new(OpenUwfConfig::default(), true);
    svc.stop();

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
    let mut sha_coord = make_coordinator();
    let mut profile = LockdownProfile::default();
    let digest_hex = format!("{:x}", Sha256::digest(b"master-key"));
    profile.session.break_glass_secret = Some(digest_hex);
    sha_coord.apply_profile(profile).unwrap();
    assert!(sha_coord.break_glass("master-key").is_ok());
}

#[test]
fn test_telemetry_commands_wmi_and_watchdog_remaining_paths() {
    use openuwf_protocol::config::{
        MtlsConfig, OpenUwfConfig, OverlayConfig, TelemetryConfig, WatchdogConfig,
    };
    use openuwf_protocol::lockdown::LockdownProfile;
    use openuwf_protocol::telemetry::{RemoteFleetCommand, SignedCommandEnvelope};
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::telemetry::{
        ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, UdpTelemetryBeacon,
    };
    use openuwf_service::watchdog::{OverlayWatchdog, WatchdogAction};
    use openuwf_service::wmi::{OpenUwfWmiDispatcher, WmiInstance, WmiValue};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let backend = Arc::new(MockWriteFilterBackend::default());
    {
        let mut tel = backend.overlay_telemetry.write().unwrap();
        tel.tier1_ram_max_bytes = 0;
        tel.tier2_disk_max_bytes = 0;
    }

    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("host"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:55"),
    ));
    assert!(beacon.build_packet().is_ok());

    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;
    let verifier = KeyedSha256Verifier::new(b"k".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"k".to_vec())),
        backend.clone(),
        coord.clone(),
        beacon,
    );
    let cert = ClientCertIdentity {
        common_name: String::from("ops"),
        fingerprint_sha256: String::from("fp"),
    };

    for (nonce, cmd) in [
        (
            1,
            RemoteFleetCommand::SetProtection {
                enable: true,
                immediate: false,
            },
        ),
        (
            2,
            RemoteFleetCommand::ApplyLockdown {
                profile: LockdownProfile::default(),
            },
        ),
        (3, RemoteFleetCommand::ReleaseLockdown { auth_token: None }),
        (
            4,
            RemoteFleetCommand::RebootWorkstation { delay_seconds: 5 },
        ),
    ] {
        let mut env = SignedCommandEnvelope {
            command: cmd,
            issued_at_utc: 1000,
            nonce,
            signer_key_id: String::from("k"),
            signature_hex: String::new(),
        };
        verifier.sign(&mut env);
        assert!(
            server
                .handle_envelope(Some(&cert), &env, 1000)
                .unwrap()
                .accepted
        );
    }

    // WMI dispatcher remaining instances & methods
    let wmi =
        OpenUwfWmiDispatcher::new(backend.clone(), OpenUwfConfig::default()).with_lockdown(coord);
    assert!(matches!(
        wmi.get_instance("UWF_Overlay", "UWF_Overlay"),
        Ok(WmiInstance::Overlay(_))
    ));
    assert!(matches!(
        wmi.get_instance("OpenUWF_Lockdown", "OpenUWF_Lockdown"),
        Ok(WmiInstance::Lockdown(_))
    ));
    assert!(wmi.get_instance("UnknownClass", "Id=\"1\"").is_err());
    let mut params = HashMap::new();
    params.insert(String::from("Percentage"), WmiValue::Uint32(101));
    assert!(wmi
        .execute_method("UWF_Overlay", "SetWarningThreshold", &params)
        .is_err());

    // Watchdog exact boundaries & stop_signal
    backend.overlay_telemetry.write().unwrap().usage_percentage = 80.0;
    let stop = Arc::new(AtomicBool::new(true));
    let wd = OverlayWatchdog::new(
        backend.clone(),
        OverlayConfig::default(),
        WatchdogConfig::default(),
        stop.clone(),
    );
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::WarningToast { .. }
    ));
    backend.overlay_telemetry.write().unwrap().usage_percentage = 92.0;
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::CriticalRebootTrigger { .. }
    ));
    stop.store(true, Ordering::SeqCst);
    wd.run_loop(|_| panic!("run_loop must exit immediately when stop_signal is true"));
}

#[test]
fn test_fleet_server_tcp_loop_and_beacon_run_loop_stop_cleanly() {
    use openuwf_protocol::config::{MtlsConfig, TelemetryConfig};
    use openuwf_protocol::telemetry::{
        RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope,
    };
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::telemetry::{
        KeyedSha256Verifier, MtlsManagementServer, UdpTelemetryBeacon,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("HOST"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:55"),
    ));

    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;
    let verifier = KeyedSha256Verifier::new(b"tcp-test-key".to_vec());
    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"tcp-test-key".to_vec())),
        backend,
        coord,
        beacon.clone(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let srv_handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: now,
        nonce: 777,
        signer_key_id: String::from("ops"),
        signature_hex: String::new(),
    };
    verifier.sign(&mut env);

    let mut stream = TcpStream::connect(addr).unwrap();
    let mut bytes = serde_json::to_vec(&env).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let res: RemoteCommandResult = serde_json::from_str(line.trim()).unwrap();
    assert!(res.accepted);
    assert!(res.telemetry.is_some());

    stop.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap();

    // Beacon run_loop exits immediately when stop_signal is already true
    beacon.run_loop(&stop);
}

#[test]
fn test_dispatcher_enforces_session_tokens_for_privileged_requests() {
    use openuwf_protocol::config::{AuthConfig, MaintenanceConfig};
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
    use openuwf_protocol::{compute_challenge_proof, OuwfError, MIN_PBKDF2_ITERATIONS};
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::dispatcher::IpcDispatcher;
    use openuwf_service::maintenance::MaintenanceRunner;
    use std::sync::Arc;

    let mut auth = AuthConfig::default();
    auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth)
        .with_passphrase("admin-pass", [0x88; 16])
        .unwrap();

    // Read-only GetStatus is allowed without session token
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::GetStatus),
        Ok(IpcResponse::Status(_))
    ));

    // Unauthenticated privileged requests must fail with AuthenticationFailed
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::SetProtection {
            enable: true,
            immediate: false
        }),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::ThawForReboots { count: 1 }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Forged session token must fail
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::WithSession {
            session_token: [0xFF; 32],
            request: Box::new(IpcRequest::SetProtection {
                enable: true,
                immediate: false
            }),
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Authenticate via salted challenge-response and obtain valid session token
    let (nonce, salt, iters) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    };
    let proof = compute_challenge_proof("admin-pass", &nonce, &salt, iters);
    let token = match dispatcher
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: nonce,
            response_mac: proof,
        })
        .unwrap()
    {
        IpcResponse::Authenticated { session_token, .. } => session_token,
        other => panic!("expected Authenticated, got {other:?}"),
    };

    // Nested WithSession must be rejected
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::WithSession {
            session_token: token,
            request: Box::new(IpcRequest::WithSession {
                session_token: token,
                request: Box::new(IpcRequest::GetStatus),
            }),
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Valid WithSession executes privileged command
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::WithSession {
            session_token: token,
            request: Box::new(IpcRequest::SetProtection {
                enable: true,
                immediate: true,
            }),
        }),
        Ok(IpcResponse::Success)
    ));
}

#[test]
fn test_a06_fleet_hmac_fail_closed_psk_default_cert_and_disabled_drop() {
    use openuwf_ctl::fleet::{
        build_and_sign_envelope, send_signed_envelope, send_signed_envelope_psk,
    };
    use openuwf_protocol::config::{FleetTransportMode, MtlsConfig, TelemetryConfig};
    use openuwf_protocol::telemetry::{RemoteFleetCommand, SignedCommandEnvelope};
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::telemetry::{
        KeyedSha256Verifier, MtlsManagementServer, SignatureVerifier, UdpTelemetryBeacon,
    };
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    // 1. Empty key verifier must fail closed even when attacker signs with empty key
    let empty_verifier = KeyedSha256Verifier::new(Vec::new());
    assert!(!empty_verifier.is_configured());
    let forged_empty = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-empty",
        b"",
        1000,
        1,
    );
    assert!(!empty_verifier.verify(&forged_empty));

    // 2. PskAead must work with MtlsConfig::default() (require_client_cert = true untouched!)
    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_a06_psk_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);
    let psk_path = temp_dir.join("fleet.key");
    let psk = [0x44u8; 32];
    std::fs::write(&psk_path, psk).unwrap();

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("PSK-DEFAULT-CERT"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:77"),
    ));

    let mut psk_mtls = MtlsConfig::default();
    assert!(psk_mtls.require_client_cert); // stays true by default
    psk_mtls.enabled = true;
    psk_mtls.transport_mode = FleetTransportMode::PskAead;
    psk_mtls.psk_key_path = psk_path.to_string_lossy().into_owned();

    let server = Arc::new(MtlsManagementServer::new(
        psk_mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"hmac-fleet-secret".to_vec())),
        backend.clone(),
        coord.clone(),
        beacon.clone(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let env: SignedCommandEnvelope = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-psk",
        b"hmac-fleet-secret",
        now,
        10,
    );
    let res = send_signed_envelope_psk(&addr.to_string(), &env, &psk, 5).unwrap();
    assert!(res.accepted);
    assert_eq!(res.telemetry.unwrap().hostname, "PSK-DEFAULT-CERT");

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&temp_dir);

    // 3. Disabled mode on serve_on_listener must refuse/drop TCP connections instead of cleartext execution
    let mut disabled_mtls = MtlsConfig::default();
    disabled_mtls.enabled = true;
    disabled_mtls.transport_mode = FleetTransportMode::Disabled;
    let disabled_server = Arc::new(MtlsManagementServer::new(
        disabled_mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"hmac-fleet-secret".to_vec())),
        backend,
        coord,
        beacon,
    ));
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let handle2 = {
        let srv = disabled_server.clone();
        let st = stop2.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener2, &st))
    };
    assert!(send_signed_envelope(&addr2.to_string(), &env, 2).is_err());
    stop2.store(true, Ordering::SeqCst);
    handle2.join().unwrap();
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_name_with_cn(cn: Option<&str>) -> Vec<u8> {
    let Some(name) = cn else {
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x0A]); // O (Organization), not CN
        let val = der_tlv(0x0C, b"OpenUWF Org");
        let mut atv_inner = Vec::new();
        atv_inner.extend_from_slice(&oid);
        atv_inner.extend_from_slice(&val);
        let rdn = der_tlv(0x31, &der_tlv(0x30, &atv_inner));
        return der_tlv(0x30, &rdn);
    };
    let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, name.as_bytes());
    let mut atv_inner = Vec::new();
    atv_inner.extend_from_slice(&oid);
    atv_inner.extend_from_slice(&val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv_inner));
    der_tlv(0x30, &rdn)
}

fn build_mock_x509_der(
    include_v3_version: bool,
    issuer_cn: Option<&str>,
    subject_cn: Option<&str>,
    spoof_extension_cn: Option<&str>,
) -> Vec<u8> {
    let mut tbs = Vec::new();
    if include_v3_version {
        tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[2])));
    }
    tbs.extend_from_slice(&der_tlv(0x02, &[1])); // serialNumber
    tbs.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48]))); // signature alg
    tbs.extend_from_slice(&der_name_with_cn(issuer_cn)); // issuer
    let validity_inner = [
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]
    .concat();
    tbs.extend_from_slice(&der_tlv(0x30, &validity_inner)); // validity
    tbs.extend_from_slice(&der_name_with_cn(subject_cn)); // subject
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // subjectPublicKeyInfo stub
    if let Some(spoof) = spoof_extension_cn {
        // Embed literal OID 2.5.4.3 + UTF8String(spoof) inside trailing [3] extensions
        let mut ext_payload = vec![0x06u8, 0x03, 0x55, 0x04, 0x03, 0x0C, spoof.len() as u8];
        ext_payload.extend_from_slice(spoof.as_bytes());
        tbs.extend_from_slice(&der_tlv(0xA3, &ext_payload));
    }
    let mut cert = Vec::new();
    cert.extend_from_slice(&der_tlv(0x30, &tbs));
    cert.extend_from_slice(&der_tlv(0x30, &[]));
    cert.extend_from_slice(&der_tlv(0x03, &[0x00]));
    der_tlv(0x30, &cert)
}

#[test]
fn test_a07_der_subject_cn_parser_ignores_issuer_and_extension_spoofing() {
    use openuwf_service::parse_subject_cn_from_cert_der;

    // 1. Trailing extension containing raw CN OID for "spoof-admin" MUST NOT overwrite Subject CN
    let cert_spoof_ext = build_mock_x509_der(
        true,
        Some("ca-issuer"),
        Some("student-kiosk"),
        Some("spoof-admin"),
    );
    assert_eq!(
        parse_subject_cn_from_cert_der(&cert_spoof_ext).as_deref(),
        Some("student-kiosk")
    );

    // 2. Missing Subject CN MUST return None even when Issuer CN and Extension CN exist
    let cert_no_subj_cn = build_mock_x509_der(true, Some("ca-admin"), None, Some("spoof-admin"));
    assert_eq!(parse_subject_cn_from_cert_der(&cert_no_subj_cn), None);

    // 3. v1 certificate without explicit [0] version tag also parses Subject CN cleanly
    let cert_v1 = build_mock_x509_der(false, Some("ca"), Some("kiosk-v1"), None);
    assert_eq!(
        parse_subject_cn_from_cert_der(&cert_v1).as_deref(),
        Some("kiosk-v1")
    );

    // 4. Truncated/non-DER garbage fails cleanly
    assert_eq!(parse_subject_cn_from_cert_der(&[0x30, 0x80, 0x00]), None);
    assert_eq!(parse_subject_cn_from_cert_der(&[]), None);
}

#[test]
fn test_a07_replay_guard_future_skew_cap_nonce_limit_and_bounded_server_line() {
    use openuwf_protocol::config::{MtlsConfig, TelemetryConfig};
    use openuwf_protocol::OuwfError;
    use openuwf_service::backend::MockWriteFilterBackend;
    use openuwf_service::telemetry::{
        KeyedSha256Verifier, MtlsManagementServer, ReplayGuard, UdpTelemetryBeacon,
    };
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // 1. Future skew strictly capped (5s) & active nonce table bounded (3)
    let guard = ReplayGuard::with_limits(60, 5, 3);
    let now = 1_700_000_000;
    assert!(guard.validate(now + 5, 1, now).is_ok());
    assert!(matches!(
        guard.validate(now + 6, 2, now),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert!(guard.validate(now, 2, now).is_ok());
    assert!(guard.validate(now, 3, now).is_ok());
    // 4th distinct nonce within active window fails closed (max_tracked_nonces == 3)
    assert!(matches!(
        guard.validate(now, 4, now),
        Err(OuwfError::AuthenticationFailed)
    ));
    // Once nonces expire past skew window, capacity frees cleanly
    assert!(guard.validate(now + 61, 4, now + 61).is_ok());

    // 2. Server read_bounded_line drops > max_frame_bytes line without OOM or executing
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coordinator()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coord.clone(),
        String::from("BOUNDED"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:88"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;
    let server = Arc::new(
        MtlsManagementServer::new(
            mtls,
            60,
            Box::new(KeyedSha256Verifier::new(b"secret".to_vec())),
            backend,
            coord,
            beacon,
        )
        .with_max_frame_bytes(1024),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let srv_handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    let mut conn = TcpStream::connect(addr).unwrap();
    let oversized = vec![b'x'; 4096];
    let _ = conn.write_all(&oversized);
    let _ = conn.shutdown(std::net::Shutdown::Write);
    let mut reply_buf = Vec::new();
    let _ = std::io::Read::read_to_end(&mut conn, &mut reply_buf);
    assert!(
        reply_buf.is_empty(),
        "oversized TCP request must be dropped"
    );

    stop.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap();
}

#[test]
fn test_a08_coordinator_release_token_config_traversal_and_auto_mount_false() {
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};
    use openuwf_service::{OpenUwfService, ProfileRepository, ThawSpaceState};
    use std::fs;

    // 1. Coordinator release(auth_token) validates token when break_glass_secret is configured
    let mut coord = make_coordinator();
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

    // 2. ProfileRepository::load_profile rejects path traversal, external files, and symlinks
    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_a08_profiles_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let valid_prof = LockdownProfile::default();
    let prof_toml = toml::to_string_pretty(&valid_prof).unwrap();
    let valid_path = temp_dir.join("valid-exam.toml");
    fs::write(&valid_path, &prof_toml).unwrap();

    let outside_path = temp_dir.with_file_name(format!("outside_{}.toml", std::process::id()));
    fs::write(&outside_path, &prof_toml).unwrap();

    let dir_str = temp_dir.to_string_lossy().to_string();
    assert!(ProfileRepository::load_profile(&dir_str, "valid-exam").is_ok());
    assert!(ProfileRepository::load_profile(&dir_str, outside_path.to_str().unwrap()).is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "../escape").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "sub/valid-exam").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, r"..\escape").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "C:escape").is_err());

    #[cfg(unix)]
    {
        let sym_profile = temp_dir.join("symlinked.toml");
        std::os::unix::fs::symlink(&outside_path, &sym_profile).unwrap();
        assert!(ProfileRepository::load_profile(&dir_str, "symlinked").is_err());
    }

    let _ = fs::remove_file(&outside_path);
    let _ = fs::remove_dir_all(&temp_dir);

    // 3. prepare_thaw_space with auto_mount == false provisions VHDX without attaching
    let mut cfg = OpenUwfConfig::default();
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 1024,
        auto_mount: false,
    };
    let svc = OpenUwfService::new(cfg, true);
    let state = svc.prepare_thaw_space().unwrap();
    assert!(matches!(state, ThawSpaceState::Detached { .. }));
}
