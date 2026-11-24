//! UI Presentation State & Controller Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{
    FilterStatusDto, IpcRequest, IpcResponse, OverlayTelemetryDto, OuwfError,
};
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

    let mut transport = MockTransport::new(vec![Ok(IpcResponse::Authenticated {
        session_token: token,
        ttl_seconds: 900,
    })]);

    let res = controller.login("adminpass", &mut transport);
    assert!(res.is_ok());
    assert!(controller.state.lock().unwrap().is_unlocked());
    assert_eq!(
        controller.state.lock().unwrap().session_token,
        Some(token)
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
