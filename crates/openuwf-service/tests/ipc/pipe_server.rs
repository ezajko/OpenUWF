//! Dual-Pipe IPC Server Framing & Privilege Isolation Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::Cursor;
use std::sync::Arc;

use openuwf_ctl::transport::transact_over_stream;
use openuwf_protocol::ipc::{
    encode_frame, IpcMessageType, IpcRequest, IpcResponse, OUWF_IPC_FRAME_HEADER_SIZE,
    OUWF_IPC_MAGIC, OUWF_IPC_VERSION,
};
use openuwf_protocol::{OpenUwfConfig, OuwfError, ProtocolError};
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
use openuwf_service::ipc_server::{IpcEndpointRole, IpcPipeServer};
use openuwf_service::{IpcDispatcher, MaintenanceRunner};

use crate::common::DuplexBuffer;

#[test]
fn test_dual_pipe_ipc_server_framing_and_privilege_isolation() {
    let mut cfg = OpenUwfConfig::default();
    cfg.auth.allow_elevated_admin_bypass = true;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maint = Arc::new(MaintenanceRunner::new(cfg.maintenance.clone()));
    let dispatcher = Arc::new(IpcDispatcher::new(backend.clone(), maint, cfg.auth.clone()));

    let admin_server = IpcPipeServer::new(dispatcher.clone(), IpcEndpointRole::Admin, 64 * 1024);
    let telemetry_server = IpcPipeServer::new(dispatcher, IpcEndpointRole::Telemetry, 64 * 1024);

    // 1. Telemetry pipe allows GetStatus and returns valid framed response readable by transact_over_stream
    let req_status = encode_frame(IpcMessageType::Request, 11, &IpcRequest::GetStatus).unwrap();
    let mut tel_duplex = DuplexBuffer {
        incoming: Cursor::new(req_status),
        outgoing: Vec::new(),
    };
    assert_eq!(
        telemetry_server
            .serve_connection(&mut tel_duplex, true)
            .unwrap(),
        1
    );
    let mut resp_stream = DuplexBuffer {
        incoming: Cursor::new(tel_duplex.outgoing),
        outgoing: Vec::new(),
    };
    let parsed = transact_over_stream(&mut resp_stream, 11, &IpcRequest::GetStatus).unwrap();
    assert!(matches!(parsed, IpcResponse::Status(_)));

    // 2. Telemetry pipe fails closed on privileged requests (including WithSession wrapper)
    let priv_frame = encode_frame(
        IpcMessageType::Request,
        12,
        &IpcRequest::WithSession {
            session_token: [0xAB; 32],
            request: Box::new(IpcRequest::SetProtection {
                enable: false,
                immediate: true,
            }),
        },
    )
    .unwrap();
    let mut tel_priv_duplex = DuplexBuffer {
        incoming: Cursor::new(priv_frame),
        outgoing: Vec::new(),
    };
    assert!(telemetry_server
        .serve_single_request(&mut tel_priv_duplex, true)
        .unwrap());
    let mut resp_priv = DuplexBuffer {
        incoming: Cursor::new(tel_priv_duplex.outgoing),
        outgoing: Vec::new(),
    };
    let err_resp = transact_over_stream(&mut resp_priv, 12, &IpcRequest::GetStatus).unwrap();
    assert!(matches!(err_resp, IpcResponse::Error { code: 5, .. }));
    assert!(backend.get_status().unwrap().is_currently_protected);

    // 3. Admin pipe executes elevated request and updates backend
    let admin_frame = encode_frame(
        IpcMessageType::Request,
        13,
        &IpcRequest::SetProtection {
            enable: false,
            immediate: true,
        },
    )
    .unwrap();
    let mut admin_duplex = DuplexBuffer {
        incoming: Cursor::new(admin_frame),
        outgoing: Vec::new(),
    };
    assert!(admin_server
        .serve_single_request(&mut admin_duplex, true)
        .unwrap());
    let mut resp_admin = DuplexBuffer {
        incoming: Cursor::new(admin_duplex.outgoing),
        outgoing: Vec::new(),
    };
    let ok_resp = transact_over_stream(&mut resp_admin, 13, &IpcRequest::GetStatus).unwrap();
    assert!(matches!(ok_resp, IpcResponse::Success));
    assert!(!backend.get_status().unwrap().is_currently_protected);

    // 4. Oversized frame payload_len rejected before payload allocation
    let mut oversized_header = Vec::with_capacity(16);
    oversized_header.extend_from_slice(&OUWF_IPC_MAGIC);
    oversized_header.extend_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    oversized_header.extend_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    oversized_header.extend_from_slice(&(128 * 1024u32).to_le_bytes());
    oversized_header.extend_from_slice(&14u32.to_le_bytes());
    let mut bad_duplex = DuplexBuffer {
        incoming: Cursor::new(oversized_header),
        outgoing: Vec::new(),
    };
    assert!(matches!(
        admin_server.serve_single_request(&mut bad_duplex, true),
        Err(OuwfError::Protocol(ProtocolError::PayloadTooLarge(_)))
    ));
}

#[test]
fn test_ipc_pipe_server_win32_listener_config_and_non_windows_parity() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(
        openuwf_protocol::MaintenanceConfig::default(),
    ));
    let dispatcher = Arc::new(IpcDispatcher::new(
        backend,
        maintenance,
        openuwf_protocol::AuthConfig::default(),
    ));

    let admin_server = IpcPipeServer::new(dispatcher.clone(), IpcEndpointRole::Admin, 65_536);
    let telemetry_server = IpcPipeServer::new(dispatcher, IpcEndpointRole::Telemetry, 65_536);

    let mut svc_cfg = openuwf_protocol::ServiceConfig::default();
    let admin_listener = admin_server.new_win32_listener(&svc_cfg).unwrap();
    assert_eq!(admin_listener.config().pipe_path, svc_cfg.pipe_name);
    let tele_listener = telemetry_server.new_win32_listener(&svc_cfg).unwrap();
    assert_eq!(
        tele_listener.config().pipe_path,
        svc_cfg.telemetry_pipe_name
    );

    svc_cfg.pipe_name = String::from("invalid-pipe-path");
    assert!(admin_server.new_win32_listener(&svc_cfg).is_err());

    #[cfg(not(windows))]
    {
        assert!(admin_listener.create_instance().is_err());
    }
}

#[test]
fn test_ipc_pipe_server_resolves_elevation_strictly_after_first_frame_read() {
    let mut cfg = OpenUwfConfig::default();
    cfg.auth.allow_elevated_admin_bypass = true;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(cfg.maintenance.clone()));
    let dispatcher = Arc::new(IpcDispatcher::new(backend.clone(), maintenance, cfg.auth));
    let admin_server = IpcPipeServer::new(dispatcher, IpcEndpointRole::Admin, 65_536);

    // 1. Clean immediate EOF does not invoke elevation resolver.
    let mut empty_stream = DuplexBuffer {
        incoming: Cursor::new(Vec::new()),
        outgoing: Vec::new(),
    };
    let mut calls = 0usize;
    let served_empty = admin_server
        .serve_connection_with_elevation(&mut empty_stream, |_| {
            calls += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(served_empty, 0);
    assert_eq!(calls, 0);

    // 2. Multi-request stream resolves elevation only after the first request bytes are consumed,
    //    caches it across subsequent requests on the same connection, and authorizes privileged ops.
    let mut req_stream = DuplexBuffer {
        incoming: Cursor::new(
            [
                encode_frame(
                    IpcMessageType::Request,
                    1,
                    &IpcRequest::SetProtection {
                        enable: false,
                        immediate: true,
                    },
                )
                .unwrap(),
                encode_frame(IpcMessageType::Request, 2, &IpcRequest::GetStatus).unwrap(),
            ]
            .concat(),
        ),
        outgoing: Vec::new(),
    };

    let mut resolve_calls = 0usize;
    let mut input_pos_at_resolve = 0u64;
    let served = admin_server
        .serve_connection_with_elevation(&mut req_stream, |s| {
            resolve_calls += 1;
            input_pos_at_resolve = s.incoming.position();
            Ok(true)
        })
        .unwrap();

    assert_eq!(served, 2);
    assert_eq!(resolve_calls, 1);
    assert!(
        input_pos_at_resolve >= OUWF_IPC_FRAME_HEADER_SIZE as u64,
        "elevation check must occur strictly after reading first frame"
    );
    assert!(!*backend.is_currently_protected.read().unwrap());
}

#[cfg(not(windows))]
#[test]
fn test_service_ipc_and_wmi_hooks_return_cleanly_on_non_windows() {
    use openuwf_service::OpenUwfService;

    let mut cfg = OpenUwfConfig::default();
    cfg.telemetry.beacon_enabled = false;
    cfg.mtls.enabled = false;

    let service = OpenUwfService::new(cfg, true);
    let ipc_handles = service.spawn_ipc_loops().unwrap();
    assert!(ipc_handles.is_empty());
    assert!(service.register_win32_wmi().unwrap().is_none());
    service.stop();
}

#[cfg(windows)]
#[test]
fn test_service_spawn_ipc_loops_serves_live_pipes_and_stops_cleanly() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use openuwf_service::OpenUwfService;
    use openuwf_win32::{NamedPipeClientConfig, Win32NamedPipeClient};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();

    let mut cfg = OpenUwfConfig::default();
    cfg.telemetry.beacon_enabled = false;
    cfg.mtls.enabled = false;
    cfg.service.pipe_name = format!(r"\\.\pipe\OpenUWF_SvcTest_Admin_{pid}_{nonce}");
    cfg.service.telemetry_pipe_name = format!(r"\\.\pipe\OpenUWF_SvcTest_Tel_{pid}_{nonce}");

    let service = OpenUwfService::new(cfg.clone(), true);
    let handles = service
        .spawn_ipc_loops()
        .expect("spawn_ipc_loops creates Windows named pipes");
    assert_eq!(handles.len(), 2);

    // 1. Admin pipe serves GetStatus via openuwf-ctl transact_over_stream on live Win32NamedPipeClient.
    let mut admin_client = Win32NamedPipeClient::connect(&NamedPipeClientConfig {
        pipe_path: cfg.service.pipe_name.clone(),
        ..NamedPipeClientConfig::default()
    })
    .expect("connect to live service admin pipe");
    let reply = transact_over_stream(&mut admin_client, 77, &IpcRequest::GetStatus).unwrap();
    assert!(matches!(reply, IpcResponse::Status { .. }));
    drop(admin_client);

    // 2. Telemetry pipe rejects privileged SetProtection without impersonating.
    let mut tel_client = Win32NamedPipeClient::connect(&NamedPipeClientConfig {
        pipe_path: cfg.service.telemetry_pipe_name.clone(),
        ..NamedPipeClientConfig::default()
    })
    .expect("connect to live service telemetry pipe");
    let tel_reply = transact_over_stream(
        &mut tel_client,
        78,
        &IpcRequest::SetProtection {
            enable: false,
            immediate: true,
        },
    )
    .unwrap();
    assert!(matches!(tel_reply, IpcResponse::Error { code: 5, .. }));
    drop(tel_client);

    // 3. stop() pokes listeners and both accept threads terminate cleanly.
    service.stop();
    for handle in handles {
        handle.join().expect("IPC loop thread joins cleanly");
    }
}
