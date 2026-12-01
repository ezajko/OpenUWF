//! Dispatcher Integration Tests for openuwf-service
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::{
    compute_challenge_proof, AuthConfig, IpcRequest, IpcResponse, MaintenanceConfig, OpenUwfConfig,
    OuwfError, PassphraseVerifier, MIN_PBKDF2_ITERATIONS,
};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::maintenance::MaintenanceRunner;
use openuwf_service::OpenUwfService;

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
    let mut auth = AuthConfig::default();
    auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let dispatcher = IpcDispatcher::new(backend.clone(), maintenance, auth)
        .with_passphrase("dispatch-pass", [0x12; 16])
        .unwrap();

    // Privileged commands without session must fail closed
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::ThawForReboots { count: 2 }),
        Err(OuwfError::AuthenticationFailed)
    ));

    let (challenge_nonce, salt, iterations) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("Expected AuthChallenge, got {other:?}"),
    };
    let response_mac =
        compute_challenge_proof("dispatch-pass", &challenge_nonce, &salt, iterations);
    let session_token = match dispatcher
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce,
            response_mac,
        })
        .unwrap()
    {
        IpcResponse::Authenticated { session_token, .. } => session_token,
        other => panic!("Expected Authenticated, got {other:?}"),
    };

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
    let mut auth = AuthConfig::default();
    auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth)
        .with_passphrase("token-pass", [0x34; 16])
        .unwrap();

    let (challenge_nonce, salt, iterations) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("Expected AuthChallenge, got {other:?}"),
    };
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
fn test_a09_fail_closed_unconfigured_verifier_and_admin_bypass_policy() {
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
    let mut bypass_auth = AuthConfig::default();
    bypass_auth.allow_elevated_admin_bypass = true;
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
    let (nonce, salt, iters) = match svc
        .dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("Expected AuthChallenge, got {other:?}"),
    };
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
