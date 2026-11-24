//! Unit tests for Session 0 Named Pipe IPC wire protocol and Postcard serialization
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::*;

#[test]
fn test_ipc_frame_roundtrip_all_requests() {
    let requests = vec![
        IpcRequest::Authenticate {
            token_hash: [0xAA; 32],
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
        IpcRequest::SetExamMode {
            active: true,
            allowed_lms_url: String::from("https://lms.university.edu"),
            block_usb_storage: true,
        },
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
    header_bytes[..4].copy_from_slice(b"FAIL"); // Invalid magic
    header_bytes[4..6].copy_from_slice(&1u16.to_le_bytes());

    let result = decode_header(&header_bytes);
    assert_eq!(result, Err(ProtocolError::InvalidMagic));
}

#[test]
fn test_ipc_unsupported_version_rejection() {
    let mut header_bytes = [0u8; OUWF_IPC_FRAME_HEADER_SIZE];
    header_bytes[..4].copy_from_slice(&OUWF_IPC_MAGIC);
    header_bytes[4..6].copy_from_slice(&999u16.to_le_bytes()); // Unsupported version

    let result = decode_header(&header_bytes);
    assert_eq!(result, Err(ProtocolError::UnsupportedVersion(999)));
}

#[test]
fn test_ipc_payload_length_mismatch() {
    let header = IpcHeader {
        magic: OUWF_IPC_MAGIC,
        version: OUWF_IPC_VERSION,
        message_type: IpcMessageType::Request as u16,
        payload_len: 100, // Claims 100 bytes
        sequence_id: 1,
    };

    let actual_bytes = [0u8; 10]; // Only 10 bytes provided
    let result: Result<IpcRequest, _> = decode_payload(&header, &actual_bytes);
    assert!(result.is_err());
}
