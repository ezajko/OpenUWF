//! Boundary, Fuzzing & Hostile-Input Edge-Case Tests for openuwf-protocol
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::ipc::OUWF_MAX_PAYLOAD_SIZE;
use openuwf_protocol::lockdown::{
    LockdownProfile, NetworkPolicy, PeripheralPolicy, TrafficFilterMode,
};
use openuwf_protocol::{
    decode_header, decode_payload, encode_frame, expand_system_path, IpcMessageType, IpcRequest,
    OuwfBootSuperblock, ProtocolError, OUWF_IPC_FRAME_HEADER_SIZE,
};

#[test]
fn test_ipc_framing_hostile_and_boundary_inputs() {
    // Unknown/invalid message type in 16-byte header
    let bad_type_hdr = [
        b'O', b'U', b'W', b'F', 1, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(matches!(
        decode_header(&bad_type_hdr),
        Err(ProtocolError::InvalidMessageType(_))
    ));

    // Payload length exceeding OUWF_MAX_PAYLOAD_SIZE (OOM DoS guard)
    let mut dos_hdr = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
    dos_hdr[0..4].copy_from_slice(b"OUWF");
    dos_hdr[4..6].copy_from_slice(&1u16.to_le_bytes());
    dos_hdr[6..8].copy_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    dos_hdr[8..12].copy_from_slice(&(OUWF_MAX_PAYLOAD_SIZE + 1).to_le_bytes());
    dos_hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        decode_header(&dos_hdr),
        Err(ProtocolError::PayloadTooLarge(_))
    ));

    // u32::MAX payload length DoS
    dos_hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_header(&dos_hdr),
        Err(ProtocolError::PayloadTooLarge(_))
    ));

    // Corrupt payload bytes on valid header
    let frame = encode_frame(IpcMessageType::Request, 99, &IpcRequest::GetStatus).unwrap();
    let hdr_arr: [u8; OUWF_IPC_FRAME_HEADER_SIZE] =
        frame[..OUWF_IPC_FRAME_HEADER_SIZE].try_into().unwrap();
    let hdr = decode_header(&hdr_arr).unwrap();
    let corrupt_payload = vec![0xFFu8; hdr.payload_len as usize];
    assert!(decode_payload::<IpcRequest>(&hdr, &corrupt_payload).is_err());
}

#[test]
fn test_superblock_corruption_and_boundary_fields() {
    let mut sb = OuwfBootSuperblock::default();
    assert!(sb.is_valid());

    // Single-bit flip in magic
    sb.magic ^= 1;
    assert!(!sb.is_valid());
    sb.magic ^= 1;

    // Unsupported version
    sb.version = 999;
    sb.update_checksum();
    assert!(!sb.is_valid());
    sb.version = 1;
    sb.update_checksum();

    // Steady-state Frozen reboot does not mutate generation or corrupt checksum
    let gen_before = sb.generation;
    assert!(sb.transition_reboot());
    assert_eq!(sb.generation, gen_before);
    assert!(sb.is_valid());
}

#[test]
fn test_expand_system_path_edge_cases() {
    assert_eq!(expand_system_path(""), "");
    assert_eq!(
        expand_system_path(r"D:\Static\Path\file.bin"),
        r"D:\Static\Path\file.bin"
    );
    let expanded = expand_system_path(r"%SystemDrive%\OpenUWF\%ProgramData%");
    assert!(!expanded.contains("%SystemDrive%"));
}

#[test]
fn test_lockdown_profile_edge_cases() {
    // Empty profile name rejected
    let mut p = LockdownProfile::default();
    p.name = String::from("   ");
    assert!(p.validate().is_err());

    // Watermark opacity NaN / negative / > 1.0 rejected
    let mut p_nan = LockdownProfile::default();
    p_nan.desktop.watermark_opacity = f32::NAN;
    assert!(p_nan.validate().is_err());

    let mut p_neg = LockdownProfile::default();
    p_neg.desktop.watermark_opacity = -0.1;
    assert!(p_neg.validate().is_err());

    let mut p_high = LockdownProfile::default();
    p_high.desktop.watermark_opacity = 1.01;
    assert!(p_high.validate().is_err());

    // Peripheral blacklist ALWAYS overrides whitelist
    let mut peri = PeripheralPolicy::default();
    peri.allowed_device_ids.push(String::from("HID\\VID_16C0*"));
    peri.blocked_device_ids
        .push(String::from("HID\\VID_16C0&PID_0486"));
    assert!(!peri.is_device_permitted("HID\\VID_16C0&PID_0486", Some(0x03)));
    assert!(peri.is_device_permitted("HID\\VID_16C0&PID_0001", Some(0x03)));

    // Network empty host/subnet rejected
    let mut net = NetworkPolicy::default();
    net.mode = TrafficFilterMode::BlockAllExceptWhitelist;
    net.allowed_hosts.push(String::new());
    assert!(net.validate().is_err());
}

#[test]
fn test_ioctl_bitmasking_and_all_codes_distinct() {
    use openuwf_protocol::ioctl::*;
    use std::collections::HashSet;

    // Out-of-range fields must be masked and not bleed into adjacent bitfields
    let clean = ctl_code(0x8000, 0x801, 0x0, 0x3);
    let dirty = ctl_code(0x1_8000, 0x1801, 0x4, 0x7);
    assert_eq!(clean, dirty);

    let codes = [
        IOCTL_OUWF_GET_STATUS,
        IOCTL_OUWF_GET_OVERLAY_STATS,
        IOCTL_OUWF_SET_NEXT_STATE,
        IOCTL_OUWF_SET_OVERLAY_CONFIG,
        IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
        IOCTL_OUWF_COMMIT_EXTENTS,
        IOCTL_OUWF_SET_ANTITAMPER,
        IOCTL_OUWF_SET_SWAP_EXTENTS,
        IOCTL_OUWF_WRITE_SUPERBLOCK,
        IOCTL_OUWF_READ_SUPERBLOCK,
    ];
    let unique: HashSet<u32> = codes.into_iter().collect();
    assert_eq!(unique.len(), 10);
}

#[test]
fn test_superblock_corrupted_transition_and_generation_wrap() {
    use openuwf_protocol::ioctl::OuwfBootSuperblock;

    // Corrupted superblock with thaw_reboots_remaining > 0 must NOT launder its CRC
    let mut sb = OuwfBootSuperblock::default();
    sb.thaw_reboots_remaining = 3;
    sb.update_checksum();
    sb.magic = 0xDEAD_BEEF;
    let bad_crc = sb.checksum_crc32;
    assert!(!sb.transition_reboot());
    assert_eq!(sb.checksum_crc32, bad_crc);
    assert_eq!(sb.thaw_reboots_remaining, 3);

    // Valid single-reboot thaw re-arms active on transition, and generation wraps cleanly
    let mut valid_sb = OuwfBootSuperblock::default();
    valid_sb.generation = u32::MAX;
    valid_sb.thaw_reboots_remaining = 1;
    valid_sb.is_active = 0;
    valid_sb.update_checksum();
    assert!(valid_sb.transition_reboot());
    assert_eq!(valid_sb.generation, 0);
    assert_eq!(valid_sb.thaw_reboots_remaining, 0);
    assert_eq!(valid_sb.is_active, 1);
    assert!(valid_sb.is_valid());
}

#[test]
fn test_ipc_trailing_bytes_smuggling_and_zero_len_rejected() {
    use openuwf_protocol::ipc::*;

    let payload = postcard::to_allocvec(&IpcRequest::GetStatus).unwrap();
    let mut smuggled = payload.clone();
    smuggled.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let mut frame = Vec::new();
    frame.extend_from_slice(&OUWF_IPC_MAGIC);
    frame.extend_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    frame.extend_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    frame.extend_from_slice(&(smuggled.len() as u32).to_le_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes());

    let header = decode_header(frame[..16].try_into().unwrap()).unwrap();
    assert!(decode_payload::<IpcRequest>(&header, &smuggled).is_err());

    // Zero-length payload must be rejected at header decode
    let mut zero_hdr = [0u8; 16];
    zero_hdr[0..4].copy_from_slice(&OUWF_IPC_MAGIC);
    zero_hdr[4..6].copy_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    zero_hdr[6..8].copy_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    assert!(decode_header(&zero_hdr).is_err());
}

#[test]
fn test_config_and_lockdown_hardening_edge_cases() {
    use openuwf_protocol::config::{expand_system_path, OverlayConfig, ServiceConfig};
    use openuwf_protocol::lockdown::{
        DesktopPolicy, ExecutionPolicy, LockdownProfile, PeripheralPolicy,
    };

    // Prefix-only pipe names & identical telemetry pipe must be rejected
    let mut svc = ServiceConfig::default();
    svc.pipe_name = String::from(r"\\.\pipe\");
    assert!(svc.validate().is_err());

    let mut svc2 = ServiceConfig::default();
    svc2.telemetry_pipe_name = svc2.pipe_name.clone();
    assert!(svc2.validate().is_err());

    // Hybrid overlay with 0 swap bytes rejected
    let mut ov = OverlayConfig::default();
    ov.tier2_swap_file_bytes = 0;
    assert!(ov.validate().is_err());

    // Case-insensitive env var expansion without double expansion
    let expanded = expand_system_path(r"%systemdrive%\openuwf\%SYSTEMROOT%\%UNKNOWN%");
    assert!(!expanded.contains("%systemdrive%"));
    assert!(!expanded.contains("%SYSTEMROOT%"));
    assert!(expanded.contains("%UNKNOWN%"));

    // PeripheralPolicy: blocked_usb_classes overrides allow_hid_devices, and *both* wildcard works
    let mut periph = PeripheralPolicy::default();
    periph.allow_hid_devices = true;
    periph.blocked_usb_classes.push(0x03); // USB_CLASS_HID
    assert!(!periph.is_device_permitted(r"USB\VID_1234&PID_5678", Some(0x03)));

    periph.blocked_usb_classes.clear();
    periph.blocked_device_ids.push(String::from("*VID_DEAD*"));
    assert!(!periph.is_device_permitted(r"USB\VID_DEAD&PID_BEEF\123", None));

    // ExecutionPolicy: whitespace kiosk_primary_binary rejected when auto_respawn_kiosk=true
    let mut exec = ExecutionPolicy::default();
    exec.auto_respawn_kiosk = true;
    exec.kiosk_primary_binary = Some(String::from("   "));
    assert!(exec.validate().is_err());

    // DesktopPolicy: whitespace watermark template rejected when enabled
    let mut desk = DesktopPolicy::default();
    desk.enable_watermark = true;
    desk.watermark_text_template = String::from("   ");
    assert!(desk.validate().is_err());

    // LockdownProfile: path traversal in profile name rejected
    let mut prof = LockdownProfile::default();
    prof.name = String::from("../evil");
    assert!(prof.validate().is_err());
    prof.name = String::from("sub\\evil");
    assert!(prof.validate().is_err());
}
