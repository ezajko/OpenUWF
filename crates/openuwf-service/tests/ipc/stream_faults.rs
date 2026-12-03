//! IPC Stream Fault-Injection & Chunked Read/Write Resilience Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;

use openuwf_ctl::transport::transact_over_stream;
use openuwf_protocol::config::{AuthConfig, MaintenanceConfig};
use openuwf_protocol::ipc::{
    encode_frame, IpcMessageType, IpcRequest, IpcResponse, OUWF_IPC_FRAME_HEADER_SIZE,
};
use openuwf_protocol::{OuwfError, ProtocolError, MIN_PBKDF2_ITERATIONS};
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
use openuwf_service::ipc_server::{IpcEndpointRole, IpcPipeServer};
use openuwf_service::{IpcDispatcher, MaintenanceRunner};

use crate::common::authenticate_session;

/// Adversarial stream adapter returning small byte chunks and periodic `ErrorKind::Interrupted`.
struct ChunkedFaultStream {
    incoming: Vec<u8>,
    read_pos: usize,
    max_chunk: usize,
    inject_eintr: bool,
    read_calls: usize,
    write_calls: usize,
    outgoing: Vec<u8>,
}

impl ChunkedFaultStream {
    fn new(incoming: Vec<u8>, max_chunk: usize, inject_eintr: bool) -> Self {
        Self {
            incoming,
            read_pos: 0,
            max_chunk: max_chunk.max(1),
            inject_eintr,
            read_calls: 0,
            write_calls: 0,
            outgoing: Vec::new(),
        }
    }
}

impl Read for ChunkedFaultStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        if self.inject_eintr && self.read_calls % 2 == 1 && !buf.is_empty() {
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
        }
        if self.read_pos >= self.incoming.len() {
            return Ok(0);
        }
        let avail = self.incoming.len() - self.read_pos;
        let step = avail.min(self.max_chunk).min(buf.len());
        buf[..step].copy_from_slice(&self.incoming[self.read_pos..self.read_pos + step]);
        self.read_pos += step;
        Ok(step)
    }
}

impl Write for ChunkedFaultStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        if self.inject_eintr && self.write_calls % 2 == 1 && !buf.is_empty() {
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
        }
        let step = buf.len().min(self.max_chunk);
        self.outgoing.extend_from_slice(&buf[..step]);
        Ok(step)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_ipc_pipe_server_and_client_survive_chunked_reads_and_eintr() {
    let auth = AuthConfig {
        pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maint = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = Arc::new(
        IpcDispatcher::new(backend.clone(), maint, auth)
            .with_passphrase("stream-secret", [0x55; 16])
            .unwrap(),
    );

    let session_token = authenticate_session(&dispatcher, "stream-secret");
    let server = IpcPipeServer::new(dispatcher, IpcEndpointRole::Admin, 64 * 1024);

    let mut wire_reqs = Vec::new();
    wire_reqs.extend_from_slice(
        &encode_frame(IpcMessageType::Request, 101, &IpcRequest::GetStatus).unwrap(),
    );
    wire_reqs.extend_from_slice(
        &encode_frame(
            IpcMessageType::Request,
            102,
            &IpcRequest::WithSession {
                session_token,
                request: Box::new(IpcRequest::SetProtection {
                    enable: false,
                    immediate: true,
                }),
            },
        )
        .unwrap(),
    );

    // 1-to-2 byte chunks + EINTR on both server read & write paths
    let mut server_stream = ChunkedFaultStream::new(wire_reqs, 2, true);
    assert_eq!(
        server.serve_connection(&mut server_stream, false).unwrap(),
        2
    );
    assert!(!backend.get_status().unwrap().is_currently_protected);

    // Now feed server's concatenated outgoing responses back through a 1-byte chunked EINTR stream
    let mut client_stream = ChunkedFaultStream::new(server_stream.outgoing, 1, true);
    let r1 = transact_over_stream(&mut client_stream, 101, &IpcRequest::GetStatus).unwrap();
    assert!(matches!(r1, IpcResponse::Status(_)));
    let r2 = transact_over_stream(&mut client_stream, 102, &IpcRequest::GetStatus).unwrap();
    assert_eq!(r2, IpcResponse::Success);
}

#[test]
fn test_ipc_pipe_server_mid_frame_eof_and_bad_message_type() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maint = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher = Arc::new(IpcDispatcher::new(backend, maint, AuthConfig::default()));
    let server = IpcPipeServer::new(dispatcher, IpcEndpointRole::Admin, 64 * 1024);

    // 1. Clean 0-byte EOF returns Ok(false).
    let mut clean_eof = ChunkedFaultStream::new(Vec::new(), 3, true);
    assert!(!server.serve_single_request(&mut clean_eof, false).unwrap());

    // 2. Mid-header EOF (8 of 16 bytes) fails deterministically.
    let valid_frame = encode_frame(IpcMessageType::Request, 1, &IpcRequest::GetStatus).unwrap();
    let mut mid_hdr = ChunkedFaultStream::new(valid_frame[..8].to_vec(), 2, true);
    assert!(matches!(
        server.serve_single_request(&mut mid_hdr, false),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // 3. Mid-payload EOF (header intact, payload truncated) fails deterministically.
    let big_req = IpcRequest::AddExclusion {
        path: String::from(r"C:\LongPath\ThatWillBeTruncated"),
    };
    let big_frame = encode_frame(IpcMessageType::Request, 2, &big_req).unwrap();
    let mut mid_payload = ChunkedFaultStream::new(
        big_frame[..OUWF_IPC_FRAME_HEADER_SIZE + 3].to_vec(),
        2,
        false,
    );
    assert!(matches!(
        server.serve_single_request(&mut mid_payload, false),
        Err(OuwfError::IpcTransport(_))
    ));

    // 4. Non-Request message type sent to server fails with InvalidMessageType.
    let resp_frame = encode_frame(IpcMessageType::Response, 3, &IpcResponse::Success).unwrap();
    let mut wrong_type = ChunkedFaultStream::new(resp_frame, 3, false);
    assert!(matches!(
        server.serve_single_request(&mut wrong_type, false),
        Err(OuwfError::Protocol(ProtocolError::InvalidMessageType(4)))
    ));
}

#[test]
fn test_transact_over_stream_fault_modes() {
    // 1. Sequence ID mismatch rejected cleanly.
    let resp_seq_99 = encode_frame(IpcMessageType::Response, 99, &IpcResponse::Success).unwrap();
    let mut s_seq = ChunkedFaultStream::new(resp_seq_99, 2, true);
    let err = transact_over_stream(&mut s_seq, 100, &IpcRequest::GetStatus).unwrap_err();
    assert!(err.to_string().contains("sequence ID mismatch"));

    // 2. Notification message type instead of Response rejected cleanly.
    let notif = encode_frame(IpcMessageType::Notification, 50, &IpcResponse::Success).unwrap();
    let mut s_notif = ChunkedFaultStream::new(notif, 2, false);
    let err2 = transact_over_stream(&mut s_notif, 50, &IpcRequest::GetStatus).unwrap_err();
    assert!(err2.to_string().contains("Unexpected IPC message type"));

    // 3. Truncated response header / payload returns IpcTransport error.
    let mut s_eof = ChunkedFaultStream::new(vec![b'O', b'U', b'W', b'F'], 1, false);
    assert!(matches!(
        transact_over_stream(&mut s_eof, 1, &IpcRequest::GetStatus),
        Err(OuwfError::IpcTransport(_))
    ));
}
