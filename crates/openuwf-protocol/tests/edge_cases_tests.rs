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
