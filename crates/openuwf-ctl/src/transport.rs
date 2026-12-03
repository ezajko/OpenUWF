//! IPC Transport Abstraction for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{Read, Write};
use std::sync::atomic::{AtomicU32, Ordering};

use openuwf_protocol::{
    decode_header, decode_payload, encode_frame, ConfigError, IpcMessageType,
    OUWF_IPC_FRAME_HEADER_SIZE,
};
use openuwf_protocol::{IpcRequest, IpcResponse, OuwfError};
#[cfg(windows)]
use openuwf_win32::{NamedPipeClientConfig, Win32NamedPipeClient};

/// Converts a client wait timeout in seconds to Win32 milliseconds, rejecting zero timeout.
pub fn timeout_secs_to_ms(timeout_secs: u64) -> Result<u32, OuwfError> {
    if timeout_secs == 0 {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Named pipe client timeout_secs must be non-zero",
        )));
    }
    let ms = timeout_secs.saturating_mul(1_000);
    Ok(u32::try_from(ms).unwrap_or(u32::MAX))
}

/// Abstraction trait representing communication with Session 0 OpenUWFService.
pub trait IpcTransport: Send + Sync {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError>;
}

/// Windows production Named Pipe transport client.
pub struct NamedPipeTransport {
    pub pipe_path: String,
    pub timeout_secs: u64,
    seq: AtomicU32,
}

impl NamedPipeTransport {
    pub fn new(pipe_path: String, timeout_secs: u64) -> Self {
        Self {
            pipe_path,
            timeout_secs,
            seq: AtomicU32::new(1),
        }
    }
}

impl IpcTransport for NamedPipeTransport {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        let seq_id = self.seq.fetch_add(1, Ordering::Relaxed);
        let _timeout_ms = timeout_secs_to_ms(self.timeout_secs)?;

        #[cfg(windows)]
        {
            let client_cfg = NamedPipeClientConfig {
                pipe_path: self.pipe_path.clone(),
                timeout_ms: _timeout_ms,
                ..NamedPipeClientConfig::default()
            };
            let mut pipe = Win32NamedPipeClient::connect(&client_cfg)?;
            transact_over_stream(&mut pipe, seq_id, request)
        }
        #[cfg(not(windows))]
        {
            let _ = (request, seq_id);
            Err(OuwfError::IpcTransport(format!(
                "Named pipes are only available natively on Windows. Target pipe was: '{}'",
                self.pipe_path
            )))
        }
    }
}

/// Sends a framed `IpcRequest` over any byte stream and reads one correlated `IpcResponse`.
pub fn transact_over_stream<S: Read + Write>(
    stream: &mut S,
    seq_id: u32,
    request: &IpcRequest,
) -> Result<IpcResponse, OuwfError> {
    let frame = encode_frame(IpcMessageType::Request, seq_id, request)?;
    stream
        .write_all(&frame)
        .map_err(|e| OuwfError::IpcTransport(format!("Failed to write request: {}", e)))?;
    stream
        .flush()
        .map_err(|e| OuwfError::IpcTransport(format!("Failed to flush pipe: {}", e)))?;

    let mut header_buf = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
    stream
        .read_exact(&mut header_buf)
        .map_err(|e| OuwfError::IpcTransport(format!("Failed to read response header: {}", e)))?;

    let header = decode_header(&header_buf)?;
    validate_response_header(&header, seq_id)?;
    let mut payload_buf = vec![0u8; header.payload_len as usize];
    stream
        .read_exact(&mut payload_buf)
        .map_err(|e| OuwfError::IpcTransport(format!("Failed to read response payload: {}", e)))?;

    let response: IpcResponse = decode_payload(&header, &payload_buf)?;
    Ok(response)
}

/// Validates that a decoded IPC response header matches the expected response type and sequence ID.
pub fn validate_response_header(
    header: &openuwf_protocol::ipc::IpcHeader,
    expected_seq_id: u32,
) -> Result<(), OuwfError> {
    if header.message_type != openuwf_protocol::ipc::IpcMessageType::Response as u16 {
        return Err(OuwfError::IpcTransport(format!(
            "Unexpected IPC message type {} (expected Response)",
            header.message_type
        )));
    }
    if header.sequence_id != expected_seq_id {
        return Err(OuwfError::IpcTransport(format!(
            "IPC sequence ID mismatch: expected {}, got {}",
            expected_seq_id, header.sequence_id
        )));
    }
    Ok(())
}

/// In-memory mock IPC transport for unit and integration testing without live pipes.
pub struct MockIpcTransport {
    pub recorded_requests: Vec<IpcRequest>,
    pub response_queue: Vec<Result<IpcResponse, OuwfError>>,
}

impl MockIpcTransport {
    pub fn new(responses: Vec<Result<IpcResponse, OuwfError>>) -> Self {
        Self {
            recorded_requests: Vec::new(),
            response_queue: responses,
        }
    }
}

impl IpcTransport for MockIpcTransport {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        self.recorded_requests.push(request.clone());
        if self.response_queue.is_empty() {
            Err(OuwfError::IpcTransport(
                "Mock IPC response queue is empty".into(),
            ))
        } else {
            self.response_queue.remove(0)
        }
    }
}
