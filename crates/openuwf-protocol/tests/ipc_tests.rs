//! Unit tests for Session 0 Named Pipe IPC wire protocol and Postcard serialization
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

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

#[test]
fn test_pbkdf2_hmac_sha256_rfc7914_vectors_and_verifier_codec() {
    // RFC 7914 §11 test vectors for PBKDF2-HMAC-SHA256
    assert_eq!(
        pbkdf2_hmac_sha256(b"passwd", b"salt", 1),
        [
            0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f, 0xec, 0x16, 0x91, 0xc2, 0x25, 0x44,
            0xb6, 0x05, 0xf9, 0x41, 0x85, 0x21, 0x6d, 0xde, 0x04, 0x65, 0xe6, 0x8b, 0x9d, 0x57,
            0xc2, 0x0d, 0xac, 0xbc,
        ]
    );
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 2),
        [
            0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0,
            0x6d, 0xd0, 0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a,
            0x95, 0x47, 0x4c, 0x43,
        ]
    );
    assert_eq!(
        pbkdf2_hmac_sha256(b"password", b"salt", 4096),
        [
            0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d, 0xb6, 0x84, 0x5c,
            0x4c, 0x8d, 0x96, 0x28, 0x93, 0xa0, 0x01, 0xce, 0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73,
            0xaa, 0x98, 0x13, 0x4a,
        ]
    );

    let salt = [0x1A; AUTH_SALT_LEN];
    let verifier =
        PassphraseVerifier::from_passphrase("admin-secret", salt, MIN_PBKDF2_ITERATIONS).unwrap();
    let encoded = verifier.encode();
    let decoded = PassphraseVerifier::parse(&encoded).unwrap();
    assert_eq!(decoded, verifier);

    // Proof generation matches derived_key MAC
    let nonce = [0x9E; 32];
    let client_mac = compute_challenge_proof("admin-secret", &nonce, &salt, MIN_PBKDF2_ITERATIONS);
    let server_mac = compute_auth_response_mac(&decoded.derived_key, &nonce);
    assert_eq!(client_mac, server_mac);
    assert_ne!(
        compute_challenge_proof("wrong-secret", &nonce, &salt, MIN_PBKDF2_ITERATIONS),
        server_mac
    );

    // Reject weak/malformed verifiers
    assert!(PassphraseVerifier::from_passphrase("", salt, MIN_PBKDF2_ITERATIONS).is_err());
    assert!(PassphraseVerifier::from_passphrase("pw", salt, 9999).is_err());
    assert!(PassphraseVerifier::parse("sha256$10000$aa$bb").is_err());
    assert!(PassphraseVerifier::parse("pbkdf2-sha256$100$00$00").is_err());
    assert!(PassphraseVerifier::parse(&format!(
        "pbkdf2-sha256$10000${}${}",
        "00".repeat(16),
        "gg".repeat(32)
    ))
    .is_err());
}
