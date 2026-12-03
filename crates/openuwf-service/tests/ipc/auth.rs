//! IPC Challenge-Response, Lockout & Session Token Security Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::config::{AuthConfig, MaintenanceConfig};
use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
use openuwf_protocol::{compute_challenge_proof, OuwfError, MIN_PBKDF2_ITERATIONS};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::maintenance::MaintenanceRunner;

use crate::common::{authenticate_session, request_challenge};

#[test]
fn test_dispatcher_auth_lockout_and_token_validation() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(Default::default()));
    let auth_cfg = AuthConfig {
        session_ttl_seconds: 600,
        max_failed_attempts: 2,
        lockout_duration_seconds: 300,
        allow_elevated_admin_bypass: false,
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        challenge_ttl_seconds: 60,
        passphrase_hash: None,
    };

    let dispatcher = IpcDispatcher::new(backend, maintenance, auth_cfg.clone())
        .with_passphrase("correct-horse-battery", [0xAB; 16])
        .unwrap();

    // Attempt 1: wrong passphrase -> AuthenticationFailed (and challenge nonce is consumed)
    let (nonce1, salt1, iters1) = request_challenge(&dispatcher);
    let wrong_mac1 = compute_challenge_proof("wrong-passphrase", &nonce1, &salt1, iters1);
    let r1 = dispatcher.dispatch(&IpcRequest::AuthResponse {
        challenge_nonce: nonce1,
        response_mac: wrong_mac1,
    });
    assert!(matches!(r1, Err(OuwfError::AuthenticationFailed)));

    // Replaying consumed nonce1 even with valid proof fails and triggers lockout (attempt 2)
    let valid_mac_on_consumed =
        compute_challenge_proof("correct-horse-battery", &nonce1, &salt1, iters1);
    let r2 = dispatcher.dispatch(&IpcRequest::AuthResponse {
        challenge_nonce: nonce1,
        response_mac: valid_mac_on_consumed,
    });
    assert!(matches!(r2, Err(OuwfError::AccountLockedOut)));

    // Even requesting a fresh challenge is rejected while locked out
    let r3 = dispatcher.dispatch(&IpcRequest::RequestAuthChallenge);
    assert!(matches!(r3, Err(OuwfError::AccountLockedOut)));

    // Fresh dispatcher accepts valid passphrase via challenge-response and issues verifiable token
    let dispatcher2 = IpcDispatcher::new(
        Arc::new(MockWriteFilterBackend::default()),
        Arc::new(MaintenanceRunner::new(Default::default())),
        auth_cfg,
    )
    .with_passphrase("correct-horse-battery", [0xCD; 16])
    .unwrap();

    let session_token = authenticate_session(&dispatcher2, "correct-horse-battery");
    assert!(dispatcher2.validate_token(&session_token));
    assert!(!dispatcher2.validate_token(&[0u8; 32]));

    // Expired challenge (challenge_ttl_seconds == 0) must be rejected fail-closed
    let expired_cfg = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        challenge_ttl_seconds: 0,
        ..Default::default()
    };
    let dispatcher3 = IpcDispatcher::new(
        Arc::new(MockWriteFilterBackend::default()),
        Arc::new(MaintenanceRunner::new(Default::default())),
        expired_cfg,
    )
    .with_passphrase("correct-horse-battery", [0xEF; 16])
    .unwrap();
    let (exp_nonce, exp_salt, exp_iters) = request_challenge(&dispatcher3);
    let exp_mac =
        compute_challenge_proof("correct-horse-battery", &exp_nonce, &exp_salt, exp_iters);
    assert!(matches!(
        dispatcher3.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: exp_nonce,
            response_mac: exp_mac,
        }),
        Err(OuwfError::AuthenticationFailed)
    ));
}

#[test]
fn test_auth_lockout_resets_after_expiry_and_token_cap() {
    let auth = AuthConfig {
        max_failed_attempts: 2,
        lockout_duration_seconds: 0, // Immediate expiry for deterministic test
        session_ttl_seconds: 60,
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend, maintenance, auth)
        .with_passphrase("secret", [0x77; 16])
        .unwrap();

    // 1st failure -> AuthenticationFailed
    let (n1, s1, i1) = request_challenge(&dispatcher);
    let bad_mac1 = compute_challenge_proof("wrong", &n1, &s1, i1);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n1,
            response_mac: bad_mac1
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // 2nd failure -> AccountLockedOut (lockout_duration_seconds == 0, so already expired)
    let (n2, s2, i2) = request_challenge(&dispatcher);
    let bad_mac2 = compute_challenge_proof("wrong", &n2, &s2, i2);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n2,
            response_mac: bad_mac2
        }),
        Err(OuwfError::AccountLockedOut)
    ));

    // Next failure after expiry must start fresh at attempt 1 (AuthenticationFailed, NOT immediate AccountLockedOut)
    let (n3, s3, i3) = request_challenge(&dispatcher);
    let bad_mac3 = compute_challenge_proof("wrong", &n3, &s3, i3);
    assert!(matches!(
        dispatcher.dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: n3,
            response_mac: bad_mac3
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Valid auth succeeds
    let (n4, s4, i4) = request_challenge(&dispatcher);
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
fn test_dispatcher_enforces_session_tokens_for_privileged_requests() {
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };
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

    let token = authenticate_session(&dispatcher, "admin-pass");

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
