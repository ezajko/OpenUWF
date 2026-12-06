//! Dual-Endpoint Named Pipe Framing Server (Spec 12 / A-16a)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openuwf_protocol::error::ProtocolError;
use openuwf_protocol::ipc::{
    decode_header, decode_payload, encode_frame, IpcMessageType, IpcRequest, IpcResponse,
    OUWF_IPC_FRAME_HEADER_SIZE,
};
use openuwf_protocol::{OuwfError, ServiceConfig};
use openuwf_win32::{
    NamedPipeServerConfig, Win32NamedPipeListener, Win32NamedPipeServerInstance,
    DEFAULT_PIPE_CONNECT_RETRY_MS,
};

use crate::dispatcher::IpcDispatcher;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_DRIVE: u32 = 15;
const ERROR_GEN_FAILURE: u32 = 31;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_DISK_FULL: u32 = 112;
const ERROR_ACCOUNT_LOCKED_OUT: u32 = 1909;

/// Named Pipe security endpoint role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcEndpointRole {
    /// Privileged pipe (`\\.\pipe\OpenUWF_IPC`, SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)`).
    Admin,
    /// Unprivileged telemetry pipe (`\\.\pipe\OpenUWF_Telemetry`), rejecting privileged requests.
    Telemetry,
}

/// Framed binary IPC server decoupling pipe OS handles from protocol dispatch.
pub struct IpcPipeServer {
    dispatcher: Arc<IpcDispatcher>,
    role: IpcEndpointRole,
    max_frame_size_bytes: u32,
    accept_error_backoff_ms: u64,
}

impl IpcPipeServer {
    pub fn new(
        dispatcher: Arc<IpcDispatcher>,
        role: IpcEndpointRole,
        max_frame_size_bytes: u32,
    ) -> Self {
        Self {
            dispatcher,
            role,
            max_frame_size_bytes,
            accept_error_backoff_ms: DEFAULT_PIPE_CONNECT_RETRY_MS,
        }
    }

    pub fn with_accept_error_backoff_ms(mut self, backoff_ms: u64) -> Self {
        self.accept_error_backoff_ms = backoff_ms.max(1);
        self
    }

    pub fn accept_error_backoff_ms(&self) -> u64 {
        self.accept_error_backoff_ms
    }

    pub fn role(&self) -> IpcEndpointRole {
        self.role
    }

    pub fn max_frame_size_bytes(&self) -> u32 {
        self.max_frame_size_bytes
    }

    fn read_and_decode_request<S: Read>(
        &self,
        stream: &mut S,
    ) -> Result<Option<(u32, IpcRequest)>, OuwfError> {
        let mut header_buf = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
        let mut read_so_far = 0usize;
        while read_so_far < OUWF_IPC_FRAME_HEADER_SIZE {
            match stream.read(&mut header_buf[read_so_far..]) {
                Ok(0) => {
                    if read_so_far == 0 {
                        return Ok(None);
                    }
                    return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                        String::from("Unexpected EOF while reading IPC frame header"),
                    )));
                }
                Ok(n) => read_so_far += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(OuwfError::IpcTransport(format!(
                        "Failed reading IPC header: {e}"
                    )))
                }
            }
        }

        let header = decode_header(&header_buf)?;
        if header.message_type != IpcMessageType::Request as u16 {
            return Err(OuwfError::Protocol(ProtocolError::InvalidMessageType(
                header.message_type,
            )));
        }
        if header.payload_len > self.max_frame_size_bytes {
            return Err(OuwfError::Protocol(ProtocolError::PayloadTooLarge(
                header.payload_len,
            )));
        }

        let mut payload_buf = vec![0u8; header.payload_len as usize];
        stream
            .read_exact(&mut payload_buf)
            .map_err(|e| OuwfError::IpcTransport(format!("Failed reading IPC payload: {e}")))?;

        let request: IpcRequest = decode_payload(&header, &payload_buf)?;
        Ok(Some((header.sequence_id, request)))
    }

    fn dispatch_and_reply<S: Write>(
        &self,
        stream: &mut S,
        sequence_id: u32,
        request: &IpcRequest,
        is_elevated_admin: bool,
    ) -> Result<(), OuwfError> {
        let response = if self.role == IpcEndpointRole::Telemetry && request.is_privileged() {
            IpcResponse::Error {
                code: ERROR_ACCESS_DENIED,
                message: String::from("Privileged operation denied on telemetry pipe"),
            }
        } else {
            match self
                .dispatcher
                .dispatch_with_elevation(request, is_elevated_admin)
            {
                Ok(resp) => resp,
                Err(err) => Self::map_error_response(err),
            }
        };

        let frame = encode_frame(IpcMessageType::Response, sequence_id, &response)?;
        stream
            .write_all(&frame)
            .map_err(|e| OuwfError::IpcTransport(format!("Failed writing IPC response: {e}")))?;
        stream
            .flush()
            .map_err(|e| OuwfError::IpcTransport(format!("Failed flushing IPC response: {e}")))?;

        Ok(())
    }

    /// Reads one request frame, enforces endpoint privilege boundaries, dispatches it,
    /// and writes one correlated response frame. Returns `Ok(false)` on clean EOF.
    pub fn serve_single_request<S: Read + Write>(
        &self,
        stream: &mut S,
        is_elevated_admin: bool,
    ) -> Result<bool, OuwfError> {
        let Some((sequence_id, request)) = self.read_and_decode_request(stream)? else {
            return Ok(false);
        };
        self.dispatch_and_reply(stream, sequence_id, &request, is_elevated_admin)?;
        Ok(true)
    }

    /// Processes sequential request/response frames until the client disconnects cleanly.
    pub fn serve_connection<S: Read + Write>(
        &self,
        stream: &mut S,
        is_elevated_admin: bool,
    ) -> Result<usize, OuwfError> {
        self.serve_connection_with_elevation(stream, |_| Ok(is_elevated_admin))
    }

    /// Processes sequential request/response frames, resolving client elevation once strictly
    /// **after** the first IPC request frame has been read (required by Win32 `ImpersonateNamedPipeClient`).
    pub fn serve_connection_with_elevation<S, F>(
        &self,
        stream: &mut S,
        mut resolve_elevation: F,
    ) -> Result<usize, OuwfError>
    where
        S: Read + Write,
        F: FnMut(&mut S) -> Result<bool, OuwfError>,
    {
        let mut count = 0usize;
        let mut cached_elevation: Option<bool> = None;
        while let Some((sequence_id, request)) = self.read_and_decode_request(stream)? {
            let is_elevated_admin = match cached_elevation {
                Some(v) => v,
                None => {
                    let v = resolve_elevation(stream)?;
                    cached_elevation = Some(v);
                    v
                }
            };
            self.dispatch_and_reply(stream, sequence_id, &request, is_elevated_admin)?;
            count += 1;
        }
        Ok(count)
    }

    /// Creates a validated SDDL-secured Win32 Named Pipe listener matching this endpoint's role.
    pub fn new_win32_listener(
        &self,
        service: &ServiceConfig,
    ) -> Result<Win32NamedPipeListener, OuwfError> {
        let is_admin = self.role == IpcEndpointRole::Admin;
        let cfg = NamedPipeServerConfig::for_endpoint(service, is_admin)?;
        Win32NamedPipeListener::new(cfg)
    }

    fn serve_accepted_win32_connection(
        &self,
        mut conn: openuwf_win32::Win32NamedPipeConnection<'_>,
    ) -> Result<usize, OuwfError> {
        let role = self.role;
        self.serve_connection_with_elevation(&mut conn, |c| match role {
            IpcEndpointRole::Admin => c.is_client_elevated_admin(),
            IpcEndpointRole::Telemetry => Ok(false),
        })
    }

    /// Accepts one Win32 Named Pipe client, resolves token elevation via `ImpersonateNamedPipeClient`
    /// only after the first IPC frame read completes, and serves framed requests until clean EOF.
    pub fn serve_win32_connection(
        &self,
        instance: &Win32NamedPipeServerInstance,
    ) -> Result<usize, OuwfError> {
        let conn = instance.accept()?;
        self.serve_accepted_win32_connection(conn)
    }

    /// Runs the blocking Win32 Named Pipe accept loop until `stop` becomes `true`.
    ///
    /// Immediately after `accept()` wakes up, checks `stop` before reading or calling
    /// `ImpersonateNamedPipeClient`, allowing clean teardown when `OpenUwfService::stop()` pokes
    /// the listening pipe handle.
    pub fn run_win32_loop(&self, instance: &Win32NamedPipeServerInstance, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match instance.accept() {
                Ok(conn) => {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = self.serve_accepted_win32_connection(conn);
                }
                Err(_) => {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(self.accept_error_backoff_ms));
                }
            }
        }
    }

    fn map_error_response(err: OuwfError) -> IpcResponse {
        let code = match &err {
            OuwfError::AuthenticationFailed => ERROR_ACCESS_DENIED,
            OuwfError::AccountLockedOut => ERROR_ACCOUNT_LOCKED_OUT,
            OuwfError::InvalidVolume(_) => ERROR_INVALID_DRIVE,
            OuwfError::OverlayExhausted => ERROR_DISK_FULL,
            OuwfError::Config(_) | OuwfError::Protocol(_) => ERROR_INVALID_PARAMETER,
            OuwfError::IoctlFailed { status } => *status,
            _ => ERROR_GEN_FAILURE,
        };
        IpcResponse::Error {
            code,
            message: err.to_string(),
        }
    }
}
