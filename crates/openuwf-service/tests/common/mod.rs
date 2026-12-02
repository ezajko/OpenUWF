//! Shared Test Fixtures & Helpers for `openuwf-service` Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![allow(dead_code)]

use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use openuwf_protocol::ioctl::{
    OuwfBasicReply, OuwfOverlayStatsReply, OuwfStatusReply, OUWF_PROTOCOL_MAGIC,
};
use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
use openuwf_protocol::{compute_challenge_proof, OuwfError, TelemetryConfig};
use openuwf_service::backend::{DriverIoctlTransport, MockWriteFilterBackend};
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::lockdown::{
    MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine, MockPeripheralEngine,
    MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine, MockWorkspaceManager,
    StandardLockdownCoordinator,
};
use openuwf_service::telemetry::UdpTelemetryBeacon;

pub fn create_test_coordinator() -> StandardLockdownCoordinator {
    StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )
}

pub fn create_test_beacon(
    backend: Arc<MockWriteFilterBackend>,
    coord: Arc<Mutex<StandardLockdownCoordinator>>,
    hostname: &str,
) -> Arc<UdpTelemetryBeacon> {
    Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend,
        coord,
        String::from(hostname),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:55"),
    ))
}

pub fn create_temp_test_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "openuwf_test_{}_{}_{:?}",
        name,
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

pub fn request_challenge(dispatcher: &IpcDispatcher) -> ([u8; 32], [u8; 16], u32) {
    match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        other => panic!("expected AuthChallenge, got {other:?}"),
    }
}

pub fn authenticate_session(dispatcher: &IpcDispatcher, password: &str) -> [u8; 32] {
    let (nonce, salt, iterations) = request_challenge(dispatcher);
    let proof = compute_challenge_proof(password, &nonce, &salt, iterations);
    match dispatcher
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: nonce,
            response_mac: proof,
        })
        .unwrap()
    {
        IpcResponse::Authenticated { session_token, .. } => session_token,
        other => panic!("expected Authenticated, got {other:?}"),
    }
}

pub struct RecordedIoctl {
    pub code: u32,
    pub in_buf: Vec<u8>,
    pub out_cap: usize,
}

#[derive(Default)]
pub struct MockIoctlTransport {
    recorded: Mutex<Vec<RecordedIoctl>>,
    responses: Mutex<VecDeque<Result<Vec<u8>, OuwfError>>>,
}

impl MockIoctlTransport {
    pub fn with_responses(responses: Vec<Result<Vec<u8>, OuwfError>>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }

    pub fn take_recorded(&self) -> Vec<RecordedIoctl> {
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

pub fn encode_status_reply(reply: &OuwfStatusReply) -> Vec<u8> {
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

pub fn encode_overlay_reply(reply: &OuwfOverlayStatsReply) -> Vec<u8> {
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

pub fn encode_basic_reply(status_code: u32) -> Vec<u8> {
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

pub struct DuplexBuffer {
    pub incoming: Cursor<Vec<u8>>,
    pub outgoing: Vec<u8>,
}

impl std::io::Read for DuplexBuffer {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.incoming.read(buf)
    }
}

impl std::io::Write for DuplexBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outgoing.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_name_with_cn(cn: Option<&str>) -> Vec<u8> {
    let Some(name) = cn else {
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x0A]);
        let val = der_tlv(0x0C, b"OpenUWF Org");
        let mut atv_inner = Vec::new();
        atv_inner.extend_from_slice(&oid);
        atv_inner.extend_from_slice(&val);
        let rdn = der_tlv(0x31, &der_tlv(0x30, &atv_inner));
        return der_tlv(0x30, &rdn);
    };
    let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, name.as_bytes());
    let mut atv_inner = Vec::new();
    atv_inner.extend_from_slice(&oid);
    atv_inner.extend_from_slice(&val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv_inner));
    der_tlv(0x30, &rdn)
}

pub fn build_mock_x509_der(
    include_v3_version: bool,
    issuer_cn: Option<&str>,
    subject_cn: Option<&str>,
    spoof_extension_cn: Option<&str>,
) -> Vec<u8> {
    let mut tbs = Vec::new();
    if include_v3_version {
        tbs.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[2])));
    }
    tbs.extend_from_slice(&der_tlv(0x02, &[1]));
    tbs.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48])));
    tbs.extend_from_slice(&der_name_with_cn(issuer_cn));
    let validity_inner = [
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]
    .concat();
    tbs.extend_from_slice(&der_tlv(0x30, &validity_inner));
    tbs.extend_from_slice(&der_name_with_cn(subject_cn));
    tbs.extend_from_slice(&der_tlv(0x30, &[]));
    if let Some(spoof) = spoof_extension_cn {
        let mut ext_payload = vec![0x06u8, 0x03, 0x55, 0x04, 0x03, 0x0C, spoof.len() as u8];
        ext_payload.extend_from_slice(spoof.as_bytes());
        tbs.extend_from_slice(&der_tlv(0xA3, &ext_payload));
    }
    let mut cert = Vec::new();
    cert.extend_from_slice(&der_tlv(0x30, &tbs));
    cert.extend_from_slice(&der_tlv(0x30, &[]));
    cert.extend_from_slice(&der_tlv(0x03, &[0x00]));
    der_tlv(0x30, &cert)
}
