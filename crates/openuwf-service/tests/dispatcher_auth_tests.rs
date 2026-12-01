//! IPC Dispatcher Authentication & Lockout Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::{
    compute_challenge_proof, AuthConfig, IpcRequest, IpcResponse, OuwfError, MIN_PBKDF2_ITERATIONS,
};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::{IpcDispatcher, MaintenanceRunner};

fn request_challenge(dispatcher: &IpcDispatcher) -> ([u8; 32], [u8; 16], u32) {
    match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("Expected AuthChallenge, got {:?}", other),
    }
}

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

    let (nonce2, salt2, iters2) = request_challenge(&dispatcher2);
    let valid_mac = compute_challenge_proof("correct-horse-battery", &nonce2, &salt2, iters2);
    let ok = dispatcher2
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: nonce2,
            response_mac: valid_mac,
        })
        .unwrap();
    match ok {
        IpcResponse::Authenticated { session_token, .. } => {
            assert!(dispatcher2.validate_token(&session_token));
            assert!(!dispatcher2.validate_token(&[0u8; 32]));
        }
        other => panic!("Expected Authenticated, got {:?}", other),
    }

    // Expired challenge (challenge_ttl_seconds == 0) must be rejected fail-closed
    let mut expired_cfg = AuthConfig::default();
    expired_cfg.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    expired_cfg.challenge_ttl_seconds = 0;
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
