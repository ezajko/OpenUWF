//! IPC Transport Abstraction for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(windows)]
use openuwf_protocol::{
    decode_header, decode_payload, encode_frame, IpcMessageType, OUWF_IPC_FRAME_HEADER_SIZE,
};
use openuwf_protocol::{IpcRequest, IpcResponse, OuwfError};

/// Abstraction trait representing communication with Session 0 OpenUWFService.
pub trait IpcTransport: Send + Sync {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError>;
}

/// Windows production Named Pipe transport client.
pub struct NamedPipeTransport {
    pub pipe_path: String,
    pub timeout_secs: u64,
}

impl NamedPipeTransport {
    pub fn new(pipe_path: String, timeout_secs: u64) -> Self {
        Self {
            pipe_path,
            timeout_secs,
        }
    }
}

impl IpcTransport for NamedPipeTransport {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        #[cfg(windows)]
        {
            use std::fs::OpenOptions;
            use std::io::{Read, Write};

            let mut pipe = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.pipe_path)
                .map_err(|e| {
                    OuwfError::IpcTransport(format!(
                        "Failed to open named pipe '{}': {}",
                        self.pipe_path, e
                    ))
                })?;

            let frame = encode_frame(IpcMessageType::Request, 1, request)?;
            pipe.write_all(&frame).map_err(|e| {
                OuwfError::IpcTransport(format!("Failed to write request: {}", e))
            })?;
            pipe.flush()
                .map_err(|e| OuwfError::IpcTransport(format!("Failed to flush pipe: {}", e)))?;

            let mut header_buf = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
            pipe.read_exact(&mut header_buf).map_err(|e| {
                OuwfError::IpcTransport(format!("Failed to read response header: {}", e))
            })?;

            let header = decode_header(&header_buf)?;
            let mut payload_buf = vec![0u8; header.payload_len as usize];
            pipe.read_exact(&mut payload_buf).map_err(|e| {
                OuwfError::IpcTransport(format!("Failed to read response payload: {}", e))
            })?;

            let response: IpcResponse = decode_payload(&header, &payload_buf)?;
            Ok(response)
        }
        #[cfg(not(windows))]
        {
            let _ = (request, self.timeout_secs);
            Err(OuwfError::IpcTransport(format!(
                "Named pipes are only available natively on Windows. Target pipe was: '{}'",
                self.pipe_path
            )))
        }
    }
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
