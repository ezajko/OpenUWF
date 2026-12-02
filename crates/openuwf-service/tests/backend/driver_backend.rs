//! Driver Backend IOCTL & Service Selection Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::ioctl::{
    OuwfOverlayStatsReply, OuwfStatusReply, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
    IOCTL_OUWF_COMMIT_EXTENTS, IOCTL_OUWF_GET_OVERLAY_STATS, IOCTL_OUWF_GET_STATUS,
    IOCTL_OUWF_SET_ANTITAMPER, IOCTL_OUWF_SET_NEXT_STATE, IOCTL_OUWF_SET_OVERLAY_CONFIG,
    OUWF_PROTOCOL_MAGIC, OUWF_PROTOCOL_VERSION,
};
use openuwf_protocol::{OpenUwfConfig, OuwfError, ProtocolError};
use openuwf_service::backend::{OpenUwfDriverBackend, WriteFilterBackend};
use openuwf_service::service::{OpenUwfService, ServiceBackendKind};

use crate::common::{
    encode_basic_reply, encode_overlay_reply, encode_status_reply, MockIoctlTransport,
};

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
fn test_service_driver_backend_selection() {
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
