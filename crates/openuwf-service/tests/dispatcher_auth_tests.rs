//! IPC Dispatcher Authentication & Lockout Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::{AuthConfig, IpcRequest, IpcResponse, OuwfError};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::{IpcDispatcher, MaintenanceRunner};
use sha2::{Digest, Sha256};

#[test]
fn test_dispatcher_auth_lockout_and_token_validation() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(Default::default()));
    let auth_cfg = AuthConfig {
        session_ttl_seconds: 600,
        max_failed_attempts: 2,
        lockout_duration_seconds: 300,
        allow_elevated_admin_bypass: false,
    };

    let expected_hash: [u8; 32] = Sha256::digest(b"correct-horse-battery").into();
    let wrong_hash: [u8; 32] = Sha256::digest(b"wrong-passphrase").into();

    let dispatcher = IpcDispatcher::new(backend, maintenance, auth_cfg)
        .with_passphrase_hash(Some(expected_hash));

    // Attempt 1: wrong passphrase -> AuthenticationFailed
    let r1 = dispatcher.dispatch(&IpcRequest::Authenticate {
        token_hash: wrong_hash,
    });
    assert!(matches!(r1, Err(OuwfError::AuthenticationFailed)));

    // Attempt 2: reaches max_failed_attempts -> AccountLockedOut
    let r2 = dispatcher.dispatch(&IpcRequest::Authenticate {
        token_hash: wrong_hash,
    });
    assert!(matches!(r2, Err(OuwfError::AccountLockedOut)));

    // Even valid passphrase is now rejected while locked out
    let r3 = dispatcher.dispatch(&IpcRequest::Authenticate {
        token_hash: expected_hash,
    });
    assert!(matches!(r3, Err(OuwfError::AccountLockedOut)));

    // Fresh dispatcher accepts valid passphrase and issues verifiable token
    let dispatcher2 = IpcDispatcher::new(
        Arc::new(MockWriteFilterBackend::default()),
        Arc::new(MaintenanceRunner::new(Default::default())),
        AuthConfig::default(),
    )
    .with_passphrase_hash(Some(expected_hash));

    let ok = dispatcher2
        .dispatch(&IpcRequest::Authenticate {
            token_hash: expected_hash,
        })
        .unwrap();
    match ok {
        IpcResponse::Authenticated { session_token, .. } => {
            assert!(dispatcher2.validate_token(&session_token));
            assert!(!dispatcher2.validate_token(&[0u8; 32]));
        }
        other => panic!("Expected Authenticated, got {:?}", other),
    }
}
