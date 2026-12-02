//! TDD Tests for OpenUwfDriverBackend, Dual-Pipe IpcPipeServer, and A-16a Adapters
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use openuwf_ctl::transport::transact_over_stream;
use openuwf_protocol::ioctl::{
    OuwfBasicReply, OuwfOverlayStatsReply, OuwfStatusReply, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
    IOCTL_OUWF_COMMIT_EXTENTS, IOCTL_OUWF_GET_OVERLAY_STATS, IOCTL_OUWF_GET_STATUS,
    IOCTL_OUWF_SET_ANTITAMPER, IOCTL_OUWF_SET_NEXT_STATE, IOCTL_OUWF_SET_OVERLAY_CONFIG,
    OUWF_PROTOCOL_MAGIC, OUWF_PROTOCOL_VERSION,
};
use openuwf_protocol::ipc::{
    encode_frame, IpcMessageType, IpcRequest, IpcResponse, OUWF_IPC_MAGIC, OUWF_IPC_VERSION,
};
use openuwf_protocol::lockdown::UpdatePolicy;
use openuwf_protocol::{OpenUwfConfig, OuwfError, ProtocolError};
use openuwf_service::backend::{
    DriverIoctlTransport, MockWriteFilterBackend, OpenUwfDriverBackend, WriteFilterBackend,
};
use openuwf_service::ipc_server::{IpcEndpointRole, IpcPipeServer};
use openuwf_service::lockdown::{
    UpdateContainmentEngine, WindowsUpdateController, SERVICE_WAASMEDICSVC,
    TASK_UPDATE_ORCHESTRATOR, TASK_WAASMEDIC,
};
use openuwf_service::service::{OpenUwfService, ServiceBackendKind};
use openuwf_service::{IpcDispatcher, MaintenanceRunner};

struct RecordedIoctl {
    code: u32,
    in_buf: Vec<u8>,
    out_cap: usize,
}

#[derive(Default)]
struct MockIoctlTransport {
    recorded: Mutex<Vec<RecordedIoctl>>,
    responses: Mutex<VecDeque<Result<Vec<u8>, OuwfError>>>,
}

impl MockIoctlTransport {
    fn with_responses(responses: Vec<Result<Vec<u8>, OuwfError>>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    fn take_recorded(&self) -> Vec<RecordedIoctl> {
        std::mem::take(&mut *self.recorded.lock().unwrap())
    }
}

impl DriverIoctlTransport for MockIoctlTransport {
    fn transact_ioctl(
        &self,
        ioctl_code: u32,
        in_buffer: &[u8],
        out_capacity: usize,
    ) -> Result<Vec<u8>, OuwfError> {
        self.recorded.lock().unwrap().push(RecordedIoctl {
            code: ioctl_code,
            in_buf: in_buffer.to_vec(),
            out_cap: out_capacity,
        });
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(Vec::new()))
    }
}

fn encode_status_reply(reply: &OuwfStatusReply) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&reply.magic.to_le_bytes());
    out.extend_from_slice(&reply.protocol_version.to_le_bytes());
    out.extend_from_slice(&reply.is_active.to_le_bytes());
    out.extend_from_slice(&reply.next_boot_active.to_le_bytes());
    out.extend_from_slice(&reply.thaw_reboots_remaining.to_le_bytes());
    out.extend_from_slice(&reply.protected_volume_mask.to_le_bytes());
    out.extend_from_slice(&reply.uptime_seconds.to_le_bytes());
    out.extend_from_slice(&reply.total_read_ops.to_le_bytes());
    out.extend_from_slice(&reply.total_write_ops.to_le_bytes());
    out.extend_from_slice(&reply.redirected_write_ops.to_le_bytes());
    out.extend_from_slice(&reply._reserved.to_le_bytes());
    assert_eq!(out.len(), 64);
    out
}

fn encode_overlay_reply(reply: &OuwfOverlayStatsReply) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&reply.magic.to_le_bytes());
    out.extend_from_slice(&reply.overlay_type.to_le_bytes());
    out.extend_from_slice(&reply.tier1_ram_used_bytes.to_le_bytes());
    out.extend_from_slice(&reply.tier1_ram_max_bytes.to_le_bytes());
    out.extend_from_slice(&reply.tier2_disk_used_bytes.to_le_bytes());
    out.extend_from_slice(&reply.tier2_disk_max_bytes.to_le_bytes());
    out.extend_from_slice(&reply.dirty_radix_nodes.to_le_bytes());
    out.extend_from_slice(&reply.overflow_drop_count.to_le_bytes());
    out.extend_from_slice(&reply._reserved.to_le_bytes());
    assert_eq!(out.len(), 64);
    out
}

fn encode_basic_reply(status_code: u32) -> Vec<u8> {
    let reply = OuwfBasicReply {
        magic: OUWF_PROTOCOL_MAGIC,
        status_code,
        message_id: 7,
        _padding: 0,
    };
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&reply.magic.to_le_bytes());
    out.extend_from_slice(&reply.status_code.to_le_bytes());
    out.extend_from_slice(&reply.message_id.to_le_bytes());
    out.extend_from_slice(&reply._padding.to_le_bytes());
    out
}

struct DuplexBuffer {
    incoming: Cursor<Vec<u8>>,
    outgoing: Vec<u8>,
}

impl std::io::Read for DuplexBuffer {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.incoming.read(buf)
    }
}

impl std::io::Write for DuplexBuffer {
    fn write(&mut self, buf: &u8_slice) -> std::io::Result<usize> {
        self.outgoing.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[allow(non_camel_case_types)]
type u8_slice = [u8];

#[test]
fn test_driver_backend_nominal_ioctls_and_wire_encoding() {
    let status_reply = OuwfStatusReply {
        magic: OUWF_PROTOCOL_MAGIC,
        protocol_version: OUWF_PROTOCOL_VERSION,
        is_active: 1,
        next_boot_active: 0,
        thaw_reboots_remaining: 2,
        protected_volume_mask: (1 << 2) | (1 << 3), // C: and D:
        uptime_seconds: 9876,
        ..OuwfStatusReply::default()
    };
    let overlay_reply = OuwfOverlayStatsReply {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 2,
        tier1_ram_used_bytes: 512,
        tier1_ram_max_bytes: 1024,
        tier2_disk_used_bytes: 512,
        tier2_disk_max_bytes: 1024,
        ..OuwfOverlayStatsReply::default()
    };

    let transport = Arc::new(MockIoctlTransport::with_responses(vec![
        Ok(encode_status_reply(&status_reply)),
        Ok(encode_overlay_reply(&overlay_reply)),
        Ok(encode_basic_reply(0)), // set_protection
        Ok(encode_basic_reply(0)), // thaw_for_reboots
        Ok(encode_basic_reply(0)), // set_overlay_thresholds
        Ok(encode_basic_reply(0)), // add_passthrough_extent
        Ok(encode_basic_reply(0)), // commit_file
        Ok(encode_basic_reply(0)), // set_anti_tamper
    ]));
    let backend = OpenUwfDriverBackend::new(transport.clone());

    let status = backend.get_status().unwrap();
    assert_eq!(status.backend_type, "OpenUwfDriver");
    assert!(status.is_currently_protected);
    assert!(!status.is_next_boot_protected);
    assert_eq!(status.thaw_reboots_remaining, 2);
    assert_eq!(status.uptime_seconds, 9876);
    let drives: Vec<char> = status.volumes.iter().map(|v| v.drive_letter).collect();
    assert_eq!(drives, vec!['C', 'D']);

    let telemetry = backend.get_overlay_telemetry().unwrap();
    assert_eq!(telemetry.overlay_type, 2);
    assert!((telemetry.usage_percentage - 50.0).abs() < 0.01);

    backend.set_protection(true, true).unwrap();
    backend.thaw_for_reboots(3).unwrap();
    backend.set_overlay_thresholds(70, 90).unwrap();
    backend.add_passthrough_extent('D', 100_000, 4096).unwrap();
    backend.commit_file(r"C:\Temp\saved.cfg").unwrap();
    backend.set_anti_tamper(true, 1234).unwrap();

    assert_eq!(
        backend.get_passthrough_extents(),
        vec![('D', 100_000, 4096)]
    );

    let recorded = transport.take_recorded();
    assert_eq!(recorded.len(), 8);
    assert_eq!(recorded[0].code, IOCTL_OUWF_GET_STATUS);
    assert_eq!(recorded[0].out_cap, 64);
    assert_eq!(recorded[1].code, IOCTL_OUWF_GET_OVERLAY_STATS);
    assert_eq!(recorded[1].out_cap, 64);
    assert_eq!(recorded[2].code, IOCTL_OUWF_SET_NEXT_STATE);
    assert_eq!(recorded[2].in_buf.len(), 16);
    assert_eq!(
        u32::from_le_bytes(recorded[2].in_buf[4..8].try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_le_bytes(recorded[2].in_buf[12..16].try_into().unwrap()),
        1
    );

    assert_eq!(recorded[3].code, IOCTL_OUWF_SET_NEXT_STATE);
    assert_eq!(
        u32::from_le_bytes(recorded[3].in_buf[4..8].try_into().unwrap()),
        0
    );
    assert_eq!(
        u32::from_le_bytes(recorded[3].in_buf[8..12].try_into().unwrap()),
        3
    );

    assert_eq!(recorded[4].code, IOCTL_OUWF_SET_OVERLAY_CONFIG);
    assert_eq!(recorded[4].in_buf.len(), 32);
    assert_eq!(
        u32::from_le_bytes(recorded[4].in_buf[24..28].try_into().unwrap()),
        70
    );
    assert_eq!(
        u32::from_le_bytes(recorded[4].in_buf[28..32].try_into().unwrap()),
        90
    );

    assert_eq!(recorded[5].code, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT);
    assert_eq!(recorded[5].in_buf.len(), 32);
    assert_eq!(
        u32::from_le_bytes(recorded[5].in_buf[4..8].try_into().unwrap()),
        3
    ); // D - A

    assert_eq!(recorded[6].code, IOCTL_OUWF_COMMIT_EXTENTS);
    assert_eq!(recorded[7].code, IOCTL_OUWF_SET_ANTITAMPER);
    assert_eq!(
        u32::from_le_bytes(recorded[7].in_buf[8..12].try_into().unwrap()),
        1234
    );
}

#[test]
fn test_driver_backend_negative_and_boundary_validation() {
    // 1. Truncated status reply fails closed
    let t1 = Arc::new(MockIoctlTransport::with_responses(vec![Ok(vec![0u8; 32])]));
    let b1 = OpenUwfDriverBackend::new(t1);
    assert!(b1.get_status().is_err());

    // 2. Bad magic or version in status reply rejected
    let mut bad_magic = encode_status_reply(&OuwfStatusReply::default());
    bad_magic[0] = 0x00;
    let t2 = Arc::new(MockIoctlTransport::with_responses(vec![Ok(bad_magic)]));
    assert!(matches!(
        OpenUwfDriverBackend::new(t2).get_status(),
        Err(OuwfError::Protocol(ProtocolError::InvalidMagic))
    ));

    let bad_ver = encode_status_reply(&OuwfStatusReply {
        protocol_version: 99,
        ..OuwfStatusReply::default()
    });
    let t3 = Arc::new(MockIoctlTransport::with_responses(vec![Ok(bad_ver)]));
    assert!(matches!(
        OpenUwfDriverBackend::new(t3).get_status(),
        Err(OuwfError::Protocol(ProtocolError::UnsupportedVersion(99)))
    ));

    // 3. STATUS_DISK_FULL maps to OverlayExhausted; generic NTSTATUS maps to IoctlFailed
    let t4 = Arc::new(MockIoctlTransport::with_responses(vec![
        Ok(encode_basic_reply(0xC000007F)),
        Ok(encode_basic_reply(0xC0000001)),
    ]));
    let b4 = OpenUwfDriverBackend::new(t4);
    assert_eq!(
        b4.set_protection(true, false),
        Err(OuwfError::OverlayExhausted)
    );
    assert_eq!(
        b4.set_protection(true, false),
        Err(OuwfError::IoctlFailed { status: 0xC0000001 })
    );

    // 4. Zero capacity telemetry does not yield NaN/Inf
    let zero_telemetry = encode_overlay_reply(&OuwfOverlayStatsReply {
        magic: OUWF_PROTOCOL_MAGIC,
        tier1_ram_used_bytes: 100,
        tier1_ram_max_bytes: 0,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 0,
        ..OuwfOverlayStatsReply::default()
    });
    let t5 = Arc::new(MockIoctlTransport::with_responses(vec![Ok(zero_telemetry)]));
    let stats = OpenUwfDriverBackend::new(t5)
        .get_overlay_telemetry()
        .unwrap();
    assert_eq!(stats.usage_percentage, 0.0);

    // 5. Invalid arguments fail locally before IOCTL dispatch
    let t6 = Arc::new(MockIoctlTransport::default());
    let b6 = OpenUwfDriverBackend::new(t6.clone());
    assert_eq!(b6.protect_volume('1'), Err(OuwfError::InvalidVolume('1')));
    assert!(b6.commit_file("").is_err());
    assert!(b6.commit_file_deletion("").is_err());
    assert!(b6.add_exclusion("").is_err());
    assert!(b6.add_passthrough_extent('C', 10, 0).is_err());
    assert!(b6.set_overlay_thresholds(0, 90).is_err());
    assert!(b6.set_overlay_thresholds(80, 80).is_err());
    assert!(b6.set_overlay_thresholds(80, 101).is_err());
    assert!(t6.take_recorded().is_empty());
}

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
fn test_update_home_hardening_and_service_driver_backend_selection() {
    let mut ctrl = WindowsUpdateController::with_home_sku_hardening();
    ctrl.apply_policy(&UpdatePolicy {
        block_windows_update: true,
        pause_bits_service: true,
        block_delivery_optimization: true,
        suppress_reboot_notifications: true,
    })
    .unwrap();
    assert!(ctrl
        .status()
        .suspended_services
        .contains(&SERVICE_WAASMEDICSVC.to_string()));
    assert!(ctrl
        .status()
        .suppressed_tasks
        .contains(&TASK_UPDATE_ORCHESTRATOR.to_string()));
    assert!(ctrl
        .status()
        .suppressed_tasks
        .contains(&TASK_WAASMEDIC.to_string()));

    ctrl.clear_policy().unwrap();
    assert!(ctrl.status().suppressed_tasks.is_empty());

    // Service fails closed if Driver backend requested without transport
    let cfg = OpenUwfConfig::default();
    assert!(
        OpenUwfService::new_with_backend(cfg.clone(), ServiceBackendKind::Driver, None).is_err()
    );

    let transport = Arc::new(MockIoctlTransport::with_responses(vec![Ok(
        encode_status_reply(&OuwfStatusReply {
            is_active: 1,
            next_boot_active: 1,
            protected_volume_mask: 1 << 2,
            ..OuwfStatusReply::default()
        }),
    )]));
    let svc =
        OpenUwfService::new_with_backend(cfg, ServiceBackendKind::Driver, Some(transport)).unwrap();
    let st = svc.backend.get_status().unwrap();
    assert_eq!(st.backend_type, "OpenUwfDriver");
}
