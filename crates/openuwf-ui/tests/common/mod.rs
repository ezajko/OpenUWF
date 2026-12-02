//! Shared Test Fixtures for openuwf-ui Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{FilterStatusDto, IpcRequest, IpcResponse, OuwfError};
use openuwf_ui::state::IpcTransport;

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

pub fn sample_filter_status(uptime_seconds: u64, thaw_reboots_remaining: u32) -> FilterStatusDto {
    FilterStatusDto {
        backend_type: String::from("Mock"),
        is_currently_protected: true,
        is_next_boot_protected: thaw_reboots_remaining == 0,
        thaw_reboots_remaining,
        uptime_seconds,
        volumes: Vec::new(),
    }
}
