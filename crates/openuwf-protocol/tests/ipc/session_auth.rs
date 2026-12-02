//! IPC Session Authentication & Verifier Codec Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::{LockdownProfile, LockdownState};
use openuwf_protocol::*;

#[test]
fn test_pbkdf2_hmac_sha256_rfc7914_vectors_and_verifier_codec() {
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

    let nonce = [0x9E; 32];
    let client_mac = compute_challenge_proof("admin-secret", &nonce, &salt, MIN_PBKDF2_ITERATIONS);
    let server_mac = compute_auth_response_mac(&decoded.derived_key, &nonce);
    assert_eq!(client_mac, server_mac);
    assert_ne!(
        compute_challenge_proof("wrong-secret", &nonce, &salt, MIN_PBKDF2_ITERATIONS),
        server_mac
    );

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

#[test]
fn test_ipc_with_session_roundtrip_and_is_privileged() {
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
fn test_ipc_lockdown_roundtrip() {
    let profile = LockdownProfile::default();
    let req = IpcRequest::ApplyLockdownProfile {
        profile: profile.clone(),
    };

    let json = serde_json::to_string(&req).expect("Failed to serialize IpcRequest");
    let deserialized: IpcRequest =
        serde_json::from_str(&json).expect("Failed to deserialize IpcRequest");
    assert_eq!(req, deserialized);

    let resp = IpcResponse::LockdownStatus {
        state: LockdownState::Locked {
            profile_name: String::from("academic-exam"),
            started_at_utc: 1700000000,
            expires_at_utc: Some(1700005400),
        },
        active_profile: Some(profile),
        seconds_remaining: Some(5400),
    };
    let resp_json = serde_json::to_string(&resp).expect("Failed to serialize IpcResponse");
    let resp_deserialized: IpcResponse =
        serde_json::from_str(&resp_json).expect("Failed to deserialize IpcResponse");
    assert_eq!(resp, resp_deserialized);
}
