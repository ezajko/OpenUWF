//! IPC Dispatcher Command & Lockdown Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::{Arc, Mutex};

use openuwf_protocol::lockdown::{LockdownProfile, LockdownState};
use openuwf_protocol::{
    compute_challenge_proof, AuthConfig, IpcRequest, IpcResponse, MaintenanceConfig, OpenUwfConfig,
    OuwfError, PassphraseVerifier, MIN_PBKDF2_ITERATIONS,
};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::maintenance::MaintenanceRunner;
use openuwf_service::OpenUwfService;

use crate::common::{authenticate_session, create_test_coordinator, request_challenge};

#[test]
fn test_dispatcher_status_flow() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend, maintenance, AuthConfig::default());

    let response = dispatcher.dispatch(&IpcRequest::GetStatus).unwrap();
    match response {
        IpcResponse::Status(status) => {
            assert!(status.is_currently_protected);
            assert_eq!(status.backend_type, "MockBackend");
        }
        _ => panic!("Expected IpcResponse::Status"),
    }
}

#[test]
fn test_dispatcher_thaw_and_protection() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };
    let dispatcher = IpcDispatcher::new(backend.clone(), maintenance, auth)
        .with_passphrase("dispatch-pass", [0x12; 16])
        .unwrap();

    // Privileged commands without session must fail closed
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::ThawForReboots { count: 2 }),
        Err(OuwfError::AuthenticationFailed)
    ));

    let session_token = authenticate_session(&dispatcher, "dispatch-pass");

    let resp = dispatcher
        .dispatch(&IpcRequest::WithSession {
            session_token,
            request: Box::new(IpcRequest::ThawForReboots { count: 2 }),
        })
        .unwrap();
    assert_eq!(resp, IpcResponse::Success);
    assert_eq!(*backend.thaw_reboots_remaining.read().unwrap(), 2);

    let resp = dispatcher
        .dispatch(&IpcRequest::WithSession {
            session_token,
            request: Box::new(IpcRequest::SetProtection {
                enable: false,
                immediate: true,
            }),
        })
        .unwrap();
    assert_eq!(resp, IpcResponse::Success);
    assert!(!*backend.is_currently_protected.read().unwrap());
}

#[test]
fn test_dispatcher_auth_token_issuance() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth)
        .with_passphrase("token-pass", [0x34; 16])
        .unwrap();

    let (challenge_nonce, salt, iterations) = request_challenge(&dispatcher);
    let response_mac = compute_challenge_proof("token-pass", &challenge_nonce, &salt, iterations);
    let response = dispatcher
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce,
            response_mac,
        })
        .unwrap();

    match response {
        IpcResponse::Authenticated {
            session_token,
            ttl_seconds,
        } => {
            assert_ne!(session_token, [0u8; 32]);
            assert_eq!(ttl_seconds, 900); // 15-minute default
        }
        _ => panic!("Expected IpcResponse::Authenticated"),
    }
}

#[test]
fn test_dispatcher_fail_closed_unconfigured_verifier_and_admin_bypass_policy() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));

    // No passphrase verifier and allow_elevated_admin_bypass == false -> fail closed for everyone
    let dispatcher =
        IpcDispatcher::new(backend.clone(), maintenance.clone(), AuthConfig::default());
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::RequestAuthChallenge),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: [0x11; 32],
            response_mac: [0x22; 32],
        }),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert!(matches!(
        dispatcher.dispatch_with_elevation(
            &IpcRequest::SetProtection {
                enable: false,
                immediate: true,
            },
            true
        ),
        Err(OuwfError::AuthenticationFailed)
    ));

    // When allow_elevated_admin_bypass == true: elevated admins may proceed, non-admins fail closed
    let bypass_auth = AuthConfig {
        allow_elevated_admin_bypass: true,
        ..Default::default()
    };
    let bypass_dispatcher = IpcDispatcher::new(backend, maintenance, bypass_auth);
    assert!(matches!(
        bypass_dispatcher.dispatch_with_elevation(
            &IpcRequest::SetProtection {
                enable: false,
                immediate: true,
            },
            false
        ),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert_eq!(
        bypass_dispatcher
            .dispatch_with_elevation(
                &IpcRequest::SetProtection {
                    enable: false,
                    immediate: true,
                },
                true
            )
            .unwrap(),
        IpcResponse::Success
    );

    // OpenUwfService::new wires config.auth.passphrase_hash into dispatcher automatically
    let mut svc_cfg = OpenUwfConfig::default();
    svc_cfg.auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let verifier =
        PassphraseVerifier::from_passphrase("svc-pass", [0x55; 16], MIN_PBKDF2_ITERATIONS).unwrap();
    svc_cfg.auth.passphrase_hash = Some(verifier.encode());
    let svc = OpenUwfService::new(svc_cfg, true);
    let (nonce, salt, iters) = request_challenge(&svc.dispatcher);
    let proof = compute_challenge_proof("svc-pass", &nonce, &salt, iters);
    assert!(matches!(
        svc.dispatcher
            .dispatch(&IpcRequest::AuthResponse {
                challenge_nonce: nonce,
                response_mac: proof,
            })
            .unwrap(),
        IpcResponse::Authenticated { .. }
    ));
}

#[test]
fn test_dispatcher_full_command_coverage_and_zero_ttl_token() {
    let auth = AuthConfig {
        session_ttl_seconds: 0,
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend.clone(), maintenance.clone(), auth)
        .with_passphrase("cov-pass", [0x99; 16])
        .unwrap();

    // Zero TTL token expires immediately
    let token0 = authenticate_session(&dispatcher, "cov-pass");
    assert!(!dispatcher.validate_token(&token0));

    // Exercise all remaining dispatch variants via elevated bypass
    let bypass_auth = AuthConfig {
        allow_elevated_admin_bypass: true,
        ..Default::default()
    };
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
fn test_ipc_dispatcher_with_lockdown() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let coordinator = Arc::new(Mutex::new(create_test_coordinator()));

    let auth = AuthConfig {
        allow_elevated_admin_bypass: true,
        ..Default::default()
    };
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
