//! IPC Binary Wire Framing & Boundary Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::ipc::OUWF_MAX_PAYLOAD_SIZE;
use openuwf_protocol::lockdown::{
    LockdownProfile, LockdownState, PreFlightCheckItem, PreFlightReport,
};
use openuwf_protocol::*;

#[test]
fn test_ipc_frame_roundtrip_all_requests() {
    let requests = vec![
        IpcRequest::RequestAuthChallenge,
        IpcRequest::AuthResponse {
            challenge_nonce: [0x11; 32],
            response_mac: [0xAA; 32],
        },
        IpcRequest::GetStatus,
        IpcRequest::GetOverlayTelemetry,
        IpcRequest::SetProtection {
            enable: true,
            immediate: false,
        },
        IpcRequest::ThawForReboots { count: 3 },
        IpcRequest::ProtectVolume { drive_letter: 'C' },
        IpcRequest::UnprotectVolume { drive_letter: 'D' },
        IpcRequest::CommitFile {
            file_path: String::from(r"C:\Windows\Temp\test.txt"),
        },
        IpcRequest::AddExclusion {
            path: String::from(r"C:\Data"),
        },
        IpcRequest::RemoveExclusion {
            path: String::from(r"C:\Data"),
        },
        IpcRequest::TriggerMaintenance {
            profile_name: String::from("lab-base-dev"),
        },
        IpcRequest::QueryLockdownStatus,
    ];

    for (seq, req) in requests.into_iter().enumerate() {
        let frame = encode_frame(IpcMessageType::Request, seq as u32, &req)
            .expect("Frame encoding must succeed");

        assert!(frame.len() >= OUWF_IPC_FRAME_HEADER_SIZE);

        let mut header_bytes = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
        header_bytes.copy_from_slice(&frame[..OUWF_IPC_FRAME_HEADER_SIZE]);

        let header = decode_header(&header_bytes).expect("Header decoding must succeed");
        assert_eq!(header.magic, OUWF_IPC_MAGIC);
        assert_eq!(header.version, OUWF_IPC_VERSION);
        assert_eq!(header.sequence_id, seq as u32);
        assert_eq!(
            IpcMessageType::try_from(header.message_type).unwrap(),
            IpcMessageType::Request
        );

        let payload_bytes = &frame[OUWF_IPC_FRAME_HEADER_SIZE..];
        let decoded_req: IpcRequest =
            decode_payload(&header, payload_bytes).expect("Payload decoding must succeed");

        assert_eq!(decoded_req, req);
    }
}

#[test]
fn test_ipc_frame_roundtrip_all_responses() {
    let responses = vec![
        IpcResponse::Success,
        IpcResponse::AuthChallenge {
            challenge_nonce: [0x22; 32],
            salt: [0x33; 16],
            iterations: 600_000,
        },
        IpcResponse::Authenticated {
            session_token: [0x55; 32],
            ttl_seconds: 900,
        },
        IpcResponse::Status(FilterStatusDto {
            backend_type: String::from("NativeMsUwf"),
            is_currently_protected: true,
            is_next_boot_protected: true,
            thaw_reboots_remaining: 0,
            uptime_seconds: 3600,
            volumes: vec![VolumeStatusDto {
                drive_letter: 'C',
                device_path: String::from(r"\Device\HarddiskVolume2"),
                is_protected: true,
                active_exclusions_count: 2,
            }],
        }),
        IpcResponse::OverlayTelemetry(OverlayTelemetryDto {
            overlay_type: 2,
            tier1_ram_used_bytes: 512 * 1024 * 1024,
            tier1_ram_max_bytes: 1024 * 1024 * 1024,
            tier2_disk_used_bytes: 2 * 1024 * 1024 * 1024,
            tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
            usage_percentage: 50.0,
            warning_threshold_percent: 80,
            critical_threshold_percent: 92,
        }),
        IpcResponse::Error {
            code: 0x80070005,
            message: String::from("Access denied"),
        },
    ];

    for (seq, resp) in responses.into_iter().enumerate() {
        let frame = encode_frame(IpcMessageType::Response, seq as u32, &resp)
            .expect("Response encoding must succeed");

        let mut header_bytes = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
        header_bytes.copy_from_slice(&frame[..OUWF_IPC_FRAME_HEADER_SIZE]);

        let header = decode_header(&header_bytes).expect("Header decoding must succeed");
        assert_eq!(header.sequence_id, seq as u32);

        let decoded_resp: IpcResponse =
            decode_payload(&header, &frame[OUWF_IPC_FRAME_HEADER_SIZE..])
                .expect("Payload decoding must succeed");

        assert_eq!(decoded_resp, resp);
    }
}

#[test]
fn test_ipc_invalid_magic_rejection() {
    let mut header_bytes = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
    header_bytes[..4].copy_from_slice(b"FAIL");
    header_bytes[4..6].copy_from_slice(&1u16.to_le_bytes());

    let result = decode_header(&header_bytes);
    assert_eq!(result, Err(ProtocolError::InvalidMagic));
}

#[test]
fn test_ipc_unsupported_version_rejection() {
    let mut header_bytes = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
    header_bytes[..4].copy_from_slice(&OUWF_IPC_MAGIC);
    header_bytes[4..6].copy_from_slice(&999u16.to_le_bytes());

    let result = decode_header(&header_bytes);
    assert_eq!(result, Err(ProtocolError::UnsupportedVersion(999)));
}

#[test]
fn test_ipc_payload_length_mismatch() {
    let header = IpcHeader {
        magic: OUWF_IPC_MAGIC,
        version: OUWF_IPC_VERSION,
        message_type: IpcMessageType::Request as u16,
        payload_len: 100,
        sequence_id: 1,
    };

    let actual_bytes = [0u8; 10];
    let result: Result<IpcRequest, _> = decode_payload(&header, &actual_bytes);
    assert!(result.is_err());
}

#[test]
fn test_ipc_framing_hostile_and_boundary_inputs() {
    let bad_type_hdr = [
        b'O', b'U', b'W', b'F', 1, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(matches!(
        decode_header(&bad_type_hdr),
        Err(ProtocolError::InvalidMessageType(_))
    ));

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

    dos_hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_header(&dos_hdr),
        Err(ProtocolError::PayloadTooLarge(_))
    ));

    let frame = encode_frame(IpcMessageType::Request, 99, &IpcRequest::GetStatus).unwrap();
    let hdr_arr: [u8; OUWF_IPC_FRAME_HEADER_SIZE] =
        frame[..OUWF_IPC_FRAME_HEADER_SIZE].try_into().unwrap();
    let hdr = decode_header(&hdr_arr).unwrap();
    let corrupt_payload = vec![0xFFu8; hdr.payload_len as usize];
    assert!(decode_payload::<IpcRequest>(&hdr, &corrupt_payload).is_err());
}

#[test]
fn test_ipc_trailing_bytes_smuggling_and_zero_len_rejected() {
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

    let mut zero_hdr = [0u8; 16];
    zero_hdr[0..4].copy_from_slice(&OUWF_IPC_MAGIC);
    zero_hdr[4..6].copy_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    zero_hdr[6..8].copy_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    assert!(decode_header(&zero_hdr).is_err());
}

#[test]
fn test_ipc_remaining_variants_and_telemetry_dto() {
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

    let mut max_hdr = [0u8; 16];
    max_hdr[0..4].copy_from_slice(&OUWF_IPC_MAGIC);
    max_hdr[4..6].copy_from_slice(&OUWF_IPC_VERSION.to_le_bytes());
    max_hdr[6..8].copy_from_slice(&(IpcMessageType::Request as u16).to_le_bytes());
    max_hdr[8..12].copy_from_slice(&OUWF_MAX_PAYLOAD_SIZE.to_le_bytes());
    assert!(decode_header(&max_hdr).is_ok());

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
