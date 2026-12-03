//! Multi-Threaded Contention Tests for Service Dispatchers & Lockdown State Machine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

use openuwf_protocol::config::{AuthConfig, MaintenanceConfig, OpenUwfConfig};
use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::MIN_PBKDF2_ITERATIONS;
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::lockdown::LockdownCoordinator;
use openuwf_service::maintenance::MaintenanceRunner;
use openuwf_service::wmi::{OpenUwfWmiDispatcher, WmiValue};

use crate::common::{authenticate_session, create_test_coordinator};

#[test]
fn test_concurrent_wmi_ipc_and_lockdown_coordinator_stress() {
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        session_ttl_seconds: 600,
        max_failed_attempts: 10,
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let coordinator = Arc::new(Mutex::new(create_test_coordinator()));

    let dispatcher = Arc::new(
        IpcDispatcher::new(backend.clone(), maintenance, auth)
            .with_passphrase("concurrent-pass", [0x42; 16])
            .unwrap()
            .with_lockdown(coordinator.clone()),
    );
    let wmi = Arc::new(
        OpenUwfWmiDispatcher::new(backend.clone(), OpenUwfConfig::default())
            .with_lockdown(coordinator.clone()),
    );

    let initial_token = authenticate_session(&dispatcher, "concurrent-pass");

    let mut handles = Vec::new();

    // 1. Two IPC worker threads hitting GetStatus, WithSession, QueryLockdownStatus, and validate_token
    for tid in 0..2u32 {
        let disp = Arc::clone(&dispatcher);
        handles.push(thread::spawn(move || {
            let my_token = if tid == 0 {
                initial_token
            } else {
                authenticate_session(&disp, "concurrent-pass")
            };

            for step in 0..40u32 {
                assert!(disp.validate_token(&my_token));
                assert!(!disp.validate_token(&[0xAA; 32]));

                assert!(matches!(
                    disp.dispatch(&IpcRequest::GetStatus),
                    Ok(IpcResponse::Status(_))
                ));
                assert!(matches!(
                    disp.dispatch(&IpcRequest::QueryLockdownStatus),
                    Ok(IpcResponse::LockdownStatus { .. })
                ));

                let excl = format!(r"C:\Concurrent\t{tid}_{step}");
                let add_res = disp.dispatch(&IpcRequest::WithSession {
                    session_token: my_token,
                    request: Box::new(IpcRequest::AddExclusion { path: excl.clone() }),
                });
                assert!(matches!(add_res, Ok(IpcResponse::Success)));

                let rem_res = disp.dispatch(&IpcRequest::WithSession {
                    session_token: my_token,
                    request: Box::new(IpcRequest::RemoveExclusion { path: excl }),
                });
                assert!(matches!(rem_res, Ok(IpcResponse::Success)));
            }
        }));
    }

    // 2. Two WMI threads enumerating all CIM classes and exercising CheckReadiness / thresholds
    for tid in 0..2u32 {
        let wmi_ref = Arc::clone(&wmi);
        handles.push(thread::spawn(move || {
            for step in 0..40u32 {
                for class_name in [
                    "UWF_Filter",
                    "UWF_Volume",
                    "UWF_Overlay",
                    "OpenUWF_Lockdown",
                ] {
                    assert!(wmi_ref.enumerate_instances(class_name).is_ok());
                }

                let mut params = HashMap::new();
                params.insert(
                    String::from("ProfilePayload"),
                    WmiValue::String(format!("concurrent-profile-{tid}-{step}")),
                );
                assert!(wmi_ref
                    .execute_method("OpenUWF_Lockdown", "CheckReadiness", &params)
                    .is_ok());

                let mut warn = HashMap::new();
                warn.insert(
                    String::from("Percentage"),
                    WmiValue::Uint32(75 + (step % 5)),
                );
                let _ = wmi_ref.execute_method("UWF_Overlay", "SetWarningThreshold", &warn);
            }
        }));
    }

    // 3. Two threads racing lockdown Apply / Tick / Release transitions through both IPC and WMI
    for _ in 0..2 {
        let disp = Arc::clone(&dispatcher);
        let wmi_ref = Arc::clone(&wmi);
        let coord_ref = Arc::clone(&coordinator);
        let tok = initial_token;
        handles.push(thread::spawn(move || {
            for _ in 0..25 {
                let profile = LockdownProfile {
                    name: String::from("stress-exam"),
                    ..Default::default()
                };
                let _ = disp.dispatch(&IpcRequest::WithSession {
                    session_token: tok,
                    request: Box::new(IpcRequest::ApplyLockdownProfile { profile }),
                });
                let _ = coord_ref.lock().unwrap().tick(1_700_000_000);
                let _ =
                    wmi_ref.execute_method("OpenUWF_Lockdown", "ReleaseLockdown", &HashMap::new());
            }
        }));
    }

    for h in handles {
        h.join()
            .expect("worker thread must complete without panicking");
    }

    // Ensure clean final unlock and healthy responsiveness after contention.
    let _ = coordinator.lock().unwrap().release(None);
    assert!(wmi.enumerate_instances("UWF_Filter").is_ok());
    assert!(dispatcher.dispatch(&IpcRequest::GetStatus).is_ok());
    assert!(backend.get_status().is_ok());
}

#[test]
fn test_concurrent_session_challenge_auth_and_validation() {
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        session_ttl_seconds: 600,
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = Arc::new(
        IpcDispatcher::new(backend, maintenance, auth)
            .with_passphrase("multi-auth-secret", [0x19; 16])
            .unwrap(),
    );

    let mut handles = Vec::new();
    for _ in 0..4 {
        let disp = Arc::clone(&dispatcher);
        handles.push(thread::spawn(move || {
            for _ in 0..10 {
                let token = authenticate_session(&disp, "multi-auth-secret");
                assert!(disp.validate_token(&token));
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}
