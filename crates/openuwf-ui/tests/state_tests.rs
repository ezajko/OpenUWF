//! UI Presentation State & Controller Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{FilterStatusDto, IpcRequest, IpcResponse, OuwfError, OverlayTelemetryDto};
use openuwf_ui::state::{ActiveTab, IpcTransport, UiController, UiState};
use openuwf_ui::UiConfig;

pub struct MockTransport {
    pub recorded_requests: Vec<IpcRequest>,
    pub response_queue: Vec<Result<IpcResponse, OuwfError>>,
}

impl MockTransport {
    pub fn new(responses: Vec<Result<IpcResponse, OuwfError>>) -> Self {
        Self {
            recorded_requests: Vec::new(),
            response_queue: responses,
        }
    }
}

impl IpcTransport for MockTransport {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        self.recorded_requests.push(request.clone());
        if self.response_queue.is_empty() {
            Err(OuwfError::IpcTransport("Queue empty".into()))
        } else {
            self.response_queue.remove(0)
        }
    }
}

#[test]
fn test_ui_state_locking_lifecycle() {
    let mut state = UiState::default();
    assert!(!state.is_unlocked());

    let token = [0x77; 32];
    state.unlock(token);
    assert!(state.is_unlocked());
    assert_eq!(state.session_token, Some(token));

    state.switch_tab(ActiveTab::ExclusionsAndCommit);
    assert_eq!(state.active_tab, ActiveTab::ExclusionsAndCommit);

    state.lock();
    assert!(!state.is_unlocked());
    assert_eq!(state.session_token, None);
}

#[test]
fn test_ui_controller_login_flow() {
    let controller = UiController::new(UiConfig::default());
    let token = [0x88; 32];
    let nonce = [0x11; 32];
    let salt = [0x22; 16];
    let expected_mac = openuwf_protocol::compute_challenge_proof(
        "adminpass",
        &nonce,
        &salt,
        openuwf_protocol::MIN_PBKDF2_ITERATIONS,
    );

    let mut transport = MockTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: nonce,
            salt,
            iterations: openuwf_protocol::MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: token,
            ttl_seconds: 900,
        }),
    ]);

    let res = controller.login("adminpass", &mut transport);
    assert!(res.is_ok());
    assert!(controller.state.lock().unwrap().is_unlocked());
    assert_eq!(controller.state.lock().unwrap().session_token, Some(token));
    assert_eq!(
        transport.recorded_requests,
        vec![
            IpcRequest::RequestAuthChallenge,
            IpcRequest::AuthResponse {
                challenge_nonce: nonce,
                response_mac: expected_mac,
            },
        ]
    );
}

#[test]
fn test_ui_controller_telemetry_and_protection() {
    let controller = UiController::new(UiConfig::default());
    let telemetry_dto = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 400 * 1024 * 1024,
        tier1_ram_max_bytes: 1024 * 1024 * 1024,
        tier2_disk_used_bytes: 1024 * 1024 * 1024,
        tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
        usage_percentage: 39.0,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };

    let mut transport = MockTransport::new(vec![Ok(IpcResponse::OverlayTelemetry(telemetry_dto))]);
    let telem = controller.refresh_telemetry(&mut transport).unwrap();
    assert_eq!(telem.usage_percentage, 39.0);
    assert!(controller.state.lock().unwrap().telemetry.is_some());

    // Test thaw for reboots
    let status_dto = FilterStatusDto {
        backend_type: "Mock".into(),
        is_currently_protected: true,
        is_next_boot_protected: false,
        thaw_reboots_remaining: 3,
        uptime_seconds: 100,
        volumes: Vec::new(),
    };

    let mut thaw_transport = MockTransport::new(vec![
        Ok(IpcResponse::Success),
        Ok(IpcResponse::Status(status_dto)),
    ]);

    let thaw_res = controller.thaw_for_reboots(3, &mut thaw_transport);
    assert!(thaw_res.is_ok());
    assert_eq!(
        thaw_transport.recorded_requests[0],
        IpcRequest::ThawForReboots { count: 3 }
    );
}

#[test]
fn test_ui_state_lock_clears_cached_data_and_failed_relogin_locks() {
    let mut state = UiState::default();
    state.unlock([0xAA; 32]);
    state.switch_tab(ActiveTab::Maintenance);
    state.status = Some(FilterStatusDto {
        backend_type: String::from("Mock"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 10,
        volumes: Vec::new(),
    });
    state.telemetry = Some(OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 10,
        tier1_ram_max_bytes: 100,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 100,
        usage_percentage: 10.0,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    });
    state.set_error("stale error".into());

    state.lock();
    assert!(!state.is_unlocked());
    assert!(state.status.is_none());
    assert!(state.telemetry.is_none());
    assert!(state.error_message.is_none());
    assert_eq!(state.active_tab, ActiveTab::Dashboard);

    // Empty passphrase rejected and failed re-login locks session
    let controller = UiController::new(UiConfig::default());
    let mut ok_transport = MockTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: [0x31; 32],
            salt: [0x32; 16],
            iterations: openuwf_protocol::MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: [0x11; 32],
            ttl_seconds: 60,
        }),
    ]);
    assert!(controller.login("valid", &mut ok_transport).is_ok());
    assert!(controller.state.lock().unwrap().is_unlocked());

    let mut empty_transport = MockTransport::new(vec![]);
    assert!(controller.login("", &mut empty_transport).is_err());
    assert!(!controller.state.lock().unwrap().is_unlocked());

    // Re-unlock then fail re-login with transport error -> must lock
    let mut ok2 = MockTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: [0x41; 32],
            salt: [0x42; 16],
            iterations: openuwf_protocol::MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: [0x22; 32],
            ttl_seconds: 60,
        }),
    ]);
    assert!(controller.login("valid", &mut ok2).is_ok());
    let mut err_transport = MockTransport::new(vec![Err(OuwfError::IpcTransport("down".into()))]);
    assert!(controller.login("valid", &mut err_transport).is_err());
    assert!(!controller.state.lock().unwrap().is_unlocked());

    // Insecure PBKDF2 iteration count in AuthChallenge fails closed and locks state
    let mut weak_transport = MockTransport::new(vec![Ok(IpcResponse::AuthChallenge {
        challenge_nonce: [0x51; 32],
        salt: [0x52; 16],
        iterations: 100,
    })]);
    assert!(controller.login("valid", &mut weak_transport).is_err());
    assert!(!controller.state.lock().unwrap().is_unlocked());
}

#[test]
fn test_ui_controller_set_protection_commit_file_and_all_tabs() {
    let controller = UiController::new(UiConfig::default());

    // set_protection success
    let status_dto = FilterStatusDto {
        backend_type: String::from("Mock"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 50,
        volumes: Vec::new(),
    };
    let mut t_prot = MockTransport::new(vec![
        Ok(IpcResponse::Success),
        Ok(IpcResponse::Status(status_dto)),
    ]);
    assert!(controller.set_protection(true, true, &mut t_prot).is_ok());
    assert_eq!(
        t_prot.recorded_requests[0],
        IpcRequest::SetProtection {
            enable: true,
            immediate: true
        }
    );

    // commit_file success & error
    let mut t_commit = MockTransport::new(vec![Ok(IpcResponse::Success)]);
    assert!(controller
        .commit_file(r"C:\Temp\a.txt", &mut t_commit)
        .is_ok());

    let mut t_commit_err = MockTransport::new(vec![Ok(IpcResponse::Error {
        code: 5,
        message: String::from("Access denied"),
    })]);
    assert!(controller
        .commit_file(r"C:\Temp\a.txt", &mut t_commit_err)
        .is_err());

    // State error helpers and all tabs
    let mut state = UiState::default();
    state.set_error(String::from("err"));
    assert_eq!(state.error_message.as_deref(), Some("err"));
    state.clear_error();
    assert!(state.error_message.is_none());
    state.switch_tab(ActiveTab::Maintenance);
    assert_eq!(state.active_tab, ActiveTab::Maintenance);
    state.switch_tab(ActiveTab::WorkstationLockdown);
    assert_eq!(state.active_tab, ActiveTab::WorkstationLockdown);
}

#[test]
fn test_ui_controller_wraps_privileged_requests_after_login() {
    let controller = UiController::new(UiConfig::default());
    let tok = [0x55u8; 32];
    let mut auth_t = MockTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: [0x61; 32],
            salt: [0x62; 16],
            iterations: openuwf_protocol::MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: tok,
            ttl_seconds: 900,
        }),
    ]);
    controller.login("admin", &mut auth_t).unwrap();

    let status_dto = FilterStatusDto {
        backend_type: String::from("Mock"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 10,
        volumes: Vec::new(),
    };
    let mut prot_t = MockTransport::new(vec![
        Ok(IpcResponse::Success),
        Ok(IpcResponse::Status(status_dto)),
    ]);
    controller.set_protection(true, false, &mut prot_t).unwrap();
    assert!(matches!(
        prot_t.recorded_requests[0],
        IpcRequest::WithSession {
            session_token,
            ..
        } if session_token == tok
    ));
}

#[test]
fn test_a11_application_window_validates_config_and_workstation_lockdown_tab() {
    use openuwf_ui::ApplicationWindow;
    use std::sync::Arc;

    let mut invalid_cfg = UiConfig::default();
    invalid_cfg.hotkey_modifiers = 0;
    let bad_app = ApplicationWindow::new(Arc::new(UiController::new(invalid_cfg)));
    assert!(bad_app.run().is_err());
    assert!(bad_app.run_with_visibility(true).is_err());

    let valid_app = ApplicationWindow::new(Arc::new(UiController::new(UiConfig::default())));
    assert!(valid_app.run_with_visibility(true).is_ok());

    let mut state = UiState::default();
    state.switch_tab(ActiveTab::WorkstationLockdown);
    assert_eq!(state.active_tab as u8, 3);
}

#[test]
fn test_ui_controller_poisoned_state_returns_error_instead_of_panicking() {
    use std::sync::Arc;

    let controller = Arc::new(UiController::new(UiConfig::default()));
    let controller_clone = Arc::clone(&controller);
    let _ = std::thread::spawn(move || {
        let _guard = controller_clone.state.lock().unwrap();
        panic!("intentional UI state poison");
    })
    .join();

    let mut auth_t = MockTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: [0x71; 32],
            salt: [0x72; 16],
            iterations: openuwf_protocol::MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: [0x73; 32],
            ttl_seconds: 60,
        }),
    ]);
    assert!(controller.login("admin", &mut auth_t).is_err());

    let status_dto = FilterStatusDto {
        backend_type: String::from("Mock"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 10,
        volumes: Vec::new(),
    };
    let mut status_t = MockTransport::new(vec![Ok(IpcResponse::Status(status_dto))]);
    assert!(controller.refresh_status(&mut status_t).is_err());

    let mut prot_t = MockTransport::new(vec![Ok(IpcResponse::Success)]);
    assert!(controller.set_protection(true, false, &mut prot_t).is_err());
    assert!(controller.thaw_for_reboots(1, &mut prot_t).is_err());
    assert!(controller
        .commit_file(r"C:\Temp\a.txt", &mut prot_t)
        .is_err());
}
