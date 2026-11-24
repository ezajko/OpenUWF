//! Dispatcher Integration Tests for openuwf-service
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::{AuthConfig, IpcRequest, IpcResponse, MaintenanceConfig};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::maintenance::MaintenanceRunner;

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
    let dispatcher = IpcDispatcher::new(backend.clone(), maintenance, AuthConfig::default());

    let resp = dispatcher
        .dispatch(&IpcRequest::ThawForReboots { count: 2 })
        .unwrap();
    assert_eq!(resp, IpcResponse::Success);
    assert_eq!(*backend.thaw_reboots_remaining.read().unwrap(), 2);

    let resp = dispatcher
        .dispatch(&IpcRequest::SetProtection {
            enable: false,
            immediate: true,
        })
        .unwrap();
    assert_eq!(resp, IpcResponse::Success);
    assert!(!*backend.is_currently_protected.read().unwrap());
}

#[test]
fn test_dispatcher_auth_token_issuance() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = IpcDispatcher::new(backend, maintenance, AuthConfig::default());

    let token_hash = [0x5A; 32];
    let response = dispatcher
        .dispatch(&IpcRequest::Authenticate { token_hash })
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
