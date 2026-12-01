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

#[test]
fn test_crc32_vectors_and_superblock_all_fields_tamper() {
    use openuwf_protocol::ioctl::{crc32_ieee, OuwfBootSuperblock};

    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    // Permanently thawed superblock (thaw_reboots_remaining == 0, is_active == 0) stays false without mutating generation
    let mut perm_thawed = OuwfBootSuperblock::default();
    perm_thawed.is_active = 0;
    perm_thawed.thaw_reboots_remaining = 0;
    perm_thawed.generation = 7;
    perm_thawed.update_checksum();
    assert!(!perm_thawed.transition_reboot());
    assert_eq!(perm_thawed.generation, 7);

    // Tampering any header field invalidates CRC32
    let mut base = OuwfBootSuperblock::default();
    base.update_checksum();
    assert!(base.is_valid());

    let mut f1 = base;
    f1.version += 1;
    assert!(!f1.is_valid());
    let mut f2 = base;
    f2.generation += 1;
    assert!(!f2.is_valid());
    let mut f3 = base;
    f3.is_active = 0;
    assert!(!f3.is_valid());
    let mut f4 = base;
    f4.thaw_reboots_remaining = 1;
    assert!(!f4.is_valid());
    let mut f5 = base;
    f5.protected_volume_mask ^= 1;
    assert!(!f5.is_valid());
    let mut f6 = base;
    f6.swap_extent_count = 1;
    assert!(!f6.is_valid());
    let mut f7 = base;
    f7.tier1_max_bytes += 4096;
    assert!(!f7.is_valid());
    let mut f8 = base;
    f8.tier2_max_bytes += 4096;
    assert!(!f8.is_valid());
    let mut f9 = base;
    f9.last_shutdown_timestamp = 12345;
    assert!(!f9.is_valid());
    let mut f10 = base;
    f10.checksum_crc32 ^= 1;
    assert!(!f10.is_valid());
}

#[test]
fn test_ipc_remaining_variants_and_telemetry_dto() {
    use openuwf_protocol::ipc::*;
    use openuwf_protocol::lockdown::{
        LockdownProfile, LockdownState, PreFlightCheckItem, PreFlightReport,
    };

    assert!(IpcMessageType::try_from(0).is_err());
    for v in 1..=5u16 {
        assert!(IpcMessageType::try_from(v).is_ok());
    }
    assert!(IpcMessageType::try_from(6).is_err());

    let reqs = [
        IpcRequest::ApplyLockdownProfile {
            profile: LockdownProfile::default(),
        },
        IpcRequest::ReleaseLockdown {
            auth_token: Some(String::from("tok")),
        },
        IpcRequest::BreakGlassLockdown {
            secret: String::from("1234"),
        },
        IpcRequest::QueryLockdownStatus,
        IpcRequest::CheckPreFlight {
            profile: LockdownProfile::default(),
        },
    ];
    for (idx, req) in reqs.iter().enumerate() {
        let frame = encode_frame(IpcMessageType::Request, idx as u32 + 1, req).unwrap();
        let hdr = decode_header(frame[..16].try_into().unwrap()).unwrap();
        let decoded: IpcRequest = decode_payload(&hdr, &frame[16..]).unwrap();
        assert_eq!(&decoded, req);
    }

    let report = PreFlightReport::new(
        String::from("exam"),
        vec![PreFlightCheckItem {
            name: String::from("WFP"),
            passed: true,
            message: String::from("OK"),
        }],
        100,
    );
    let resps = [
        IpcResponse::LockdownStatus {
            state: LockdownState::Unlocked,
            active_profile: None,
            seconds_remaining: None,
        },
        IpcResponse::PreFlightReport(report),
    ];
    for (idx, resp) in resps.iter().enumerate() {
        let frame = encode_frame(IpcMessageType::Response, idx as u32 + 10, resp).unwrap();
        let hdr = decode_header(frame[..16].try_into().unwrap()).unwrap();
        let decoded: IpcResponse = decode_payload(&hdr, &frame[16..]).unwrap();
        assert_eq!(&decoded, resp);
    }

    // Exact OUWF_MAX_PAYLOAD_SIZE header passes
    let mut max_hdr = [0u8; 16];
    max_hdr[0..4].copy_from_slice(&OUWF_IPC_MAGIC);
    max_hdr[4..6].copy_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    max_hdr[6..8].copy_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    max_hdr[8..12].copy_from_slice(&OUWF_MAX_PAYLOAD_SIZE.to_le_bytes());
    assert!(decode_header(&max_hdr).is_ok());

    // OverlayTelemetryDto with NaN/Infinity roundtrips cleanly over postcard
    let nan_dto = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 0,
        tier1_ram_max_bytes: 1024,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 2048,
        usage_percentage: f32::NAN,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };
    let frame = encode_frame(
        IpcMessageType::Response,
        1,
        &IpcResponse::OverlayTelemetry(nan_dto),
    )
    .unwrap();
    let hdr = decode_header(frame[..16].try_into().unwrap()).unwrap();
    let decoded: IpcResponse = decode_payload(&hdr, &frame[16..]).unwrap();
    if let IpcResponse::OverlayTelemetry(d) = decoded {
        assert!(d.usage_percentage.is_nan());
    } else {
        panic!("expected OverlayTelemetry");
    }
}

#[test]
fn test_config_and_lockdown_remaining_boundaries() {
    use openuwf_protocol::config::*;
    use openuwf_protocol::lockdown::*;
    use openuwf_protocol::telemetry::{RemoteCommandResult, RemoteFleetCommand};

    // AuthConfig boundaries
    let mut auth = AuthConfig::default();
    assert!(auth.validate().is_ok());
    auth.session_ttl_seconds = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.max_failed_attempts = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.challenge_ttl_seconds = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.pbkdf2_iterations = 9_999;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.passphrase_hash = Some(String::from("unsalted-sha256-deadbeef"));
    assert!(auth.validate().is_err());
    let valid_verifier = openuwf_protocol::PassphraseVerifier::from_passphrase(
        "test-passphrase",
        [0x42; 16],
        10_000,
    )
    .unwrap();
    auth.passphrase_hash = Some(valid_verifier.encode());
    assert!(auth.validate().is_ok());

    // MaintenanceConfig boundaries
    let mut maint = MaintenanceConfig::default();
    maint.execution_timeout_seconds = 59;
    assert!(maint.validate().is_err());
    maint = MaintenanceConfig::default();
    maint.script_runner_path.clear();
    assert!(maint.validate().is_err());

    // LockdownConfig boundaries
    let mut lc = LockdownConfig::default();
    lc.auto_apply_on_boot = true;
    lc.default_profile = String::from("   ");
    assert!(lc.validate().is_err());
    lc.default_profile = String::from("default-lab");
    assert!(lc.validate().is_ok());

    // WatchdogConfig boundaries
    let mut wd = WatchdogConfig::default();
    wd.poll_interval_ms = 249;
    assert!(wd.validate().is_err());
    wd.poll_interval_ms = 250;
    wd.critical_reboot_delay_seconds = 9;
    assert!(wd.validate().is_err());
    wd.critical_reboot_delay_seconds = 10;
    assert!(wd.validate().is_ok());

    // MtlsConfig empty listen_address when enabled
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.listen_address = String::from("   ");
    assert!(mtls.validate().is_err());

    // TelemetryConfig with empty multicast_group + non-empty unicast_targets is valid
    let mut tel = TelemetryConfig::default();
    tel.beacon_enabled = true;
    tel.multicast_group.clear();
    tel.unicast_targets.push(String::from("10.0.0.5:9000"));
    assert!(tel.validate().is_ok());

    // DesktopPolicy opacity boundaries
    let mut desk = DesktopPolicy::default();
    desk.watermark_opacity = 0.0;
    assert!(desk.validate().is_ok());
    desk.watermark_opacity = 1.0;
    assert!(desk.validate().is_ok());
    desk.watermark_opacity = f32::INFINITY;
    assert!(desk.validate().is_err());
    desk.watermark_opacity = f32::NEG_INFINITY;
    assert!(desk.validate().is_err());

    // EnvironmentPolicy audio volume boundaries
    let mut env = EnvironmentPolicy::default();
    env.max_audio_output_volume_pct = Some(0);
    assert!(env.validate().is_ok());
    env.max_audio_output_volume_pct = Some(100);
    assert!(env.validate().is_ok());
    env.max_audio_output_volume_pct = Some(101);
    assert!(env.validate().is_err());

    // PeripheralPolicy *suffix wildcard & USBSTOR without class
    let mut periph = PeripheralPolicy::default();
    periph.pnp_check_interval_ms = 49;
    assert!(periph.validate().is_err());
    periph.pnp_check_interval_ms = 50;
    assert!(periph.validate().is_ok());
    assert!(!periph.is_device_permitted(r"USBSTOR\DISK&VEN_SANDISK", None));
    periph.allowed_usb_classes.push(0x03);
    assert!(!periph.is_device_permitted(r"USB\PRINTER", Some(0x07)));
    periph.blocked_device_ids.push(String::from("*BAD_DEV"));
    assert!(!periph.is_device_permitted(r"USB\MY_BAD_DEV", Some(0x03)));

    // WorkspacePolicy min size
    let mut ws = WorkspacePolicy::default();
    ws.enabled = true;
    ws.max_scratchpad_bytes = 1024 * 1024 - 1;
    assert!(ws.validate().is_err());
    ws.max_scratchpad_bytes = 1024 * 1024;
    assert!(ws.validate().is_ok());

    // SessionPolicy tick == 0
    let mut sess = SessionPolicy::default();
    sess.tick_interval_seconds = 0;
    assert!(sess.validate().is_err());

    // LockdownState variants
    assert!(!LockdownState::Validating {
        profile_name: String::from("p")
    }
    .is_locked());
    assert!(!LockdownState::BreakGlass {
        profile_name: String::from("p"),
        unlocked_by: String::from("admin"),
        timestamp_utc: 1,
    }
    .is_locked());
    assert!(!LockdownState::Terminating {
        profile_name: String::from("p"),
        action: PostSessionAction::RebootAndRestore,
    }
    .is_locked());

    // RemoteCommandResult & ApplyLockdown postcard roundtrip
    let cmd = RemoteFleetCommand::ApplyLockdown {
        profile: LockdownProfile::default(),
    };
    let bytes = postcard::to_allocvec(&cmd).unwrap();
    let decoded: RemoteFleetCommand = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, cmd);

    let res = RemoteCommandResult {
        accepted: true,
        message: String::from("ok"),
        telemetry: None,
    };
    let rbytes = postcard::to_allocvec(&res).unwrap();
    let rdecoded: RemoteCommandResult = postcard::from_bytes(&rbytes).unwrap();
    assert_eq!(rdecoded, res);
}

#[test]
fn test_ipc_with_session_roundtrip_and_is_privileged() {
    use openuwf_protocol::ipc::*;

    assert!(!IpcRequest::GetStatus.is_privileged());
    assert!(!IpcRequest::GetOverlayTelemetry.is_privileged());
    assert!(!IpcRequest::BreakGlassLockdown {
        secret: String::from("1234")
    }
    .is_privileged());
    assert!(IpcRequest::SetProtection {
        enable: true,
        immediate: false
    }
    .is_privileged());

    let wrapped = IpcRequest::WithSession {
        session_token: [0xAB; 32],
        request: Box::new(IpcRequest::ThawForReboots { count: 2 }),
    };
    assert!(wrapped.is_privileged());

    let frame = encode_frame(IpcMessageType::Request, 77, &wrapped).unwrap();
    let hdr = decode_header(frame[..16].try_into().unwrap()).unwrap();
    let decoded: IpcRequest = decode_payload(&hdr, &frame[16..]).unwrap();
    assert_eq!(decoded, wrapped);
}

#[test]
fn test_fuzz_ipc_header_payload_and_superblock_no_panic() {
    use openuwf_protocol::ioctl::OuwfBootSuperblock;
    use openuwf_protocol::ipc::{decode_header, decode_payload, IpcRequest, IpcResponse};

    // Deterministic SplitMix64 PRNG (no external dependency required)
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    // 1. Fuzz 1,000 random headers and payload slices -> must never panic
    for i in 0..1000usize {
        let mut hdr_bytes = [0u8; 16];
        for chunk in hdr_bytes.chunks_mut(8) {
            let v = next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        // Also test valid magic prefix 25% of the time to reach payload decode paths
        if i % 4 == 0 {
            hdr_bytes[0..4].copy_from_slice(b"OUWF");
            hdr_bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        }
        if let Ok(hdr) = decode_header(&hdr_bytes) {
            let len = (next_u64() as usize) % 256;
            let mut payload = vec![0u8; len];
            for b in &mut payload {
                *b = next_u64() as u8;
            }
            let _ = decode_payload::<IpcRequest>(&hdr, &payload);
            let _ = decode_payload::<IpcResponse>(&hdr, &payload);
        }
    }

    // 2. Fuzz 500 random bit-flips in OuwfBootSuperblock -> must fail CRC & refuse transition
    for _ in 0..500 {
        let mut sb = OuwfBootSuperblock::default();
        sb.thaw_reboots_remaining = ((next_u64() % 10) + 1) as u32;
        sb.is_active = 0;
        sb.update_checksum();
        assert!(sb.is_valid());

        // Flip a random bit in the first 64 header bytes
        let byte_idx = (next_u64() as usize) % 64;
        let bit_mask = 1u8 << ((next_u64() % 8) as u8);
        // SAFETY-free field tamper via serialized-like field mutation:
        match byte_idx % 6 {
            0 => sb.magic ^= u64::from(bit_mask),
            1 => sb.version ^= u32::from(bit_mask),
            2 => sb.generation ^= u32::from(bit_mask),
            3 => sb.thaw_reboots_remaining ^= u32::from(bit_mask),
            4 => sb.tier1_max_bytes ^= u64::from(bit_mask),
            _ => sb.checksum_crc32 ^= u32::from(bit_mask),
        }
        assert!(!sb.is_valid());
        let saved_crc = sb.checksum_crc32;
        assert!(!sb.transition_reboot());
        assert_eq!(sb.checksum_crc32, saved_crc);
    }
}
