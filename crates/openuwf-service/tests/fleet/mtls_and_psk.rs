//! Fleet mTLS, PSK AEAD, HMAC Fail-Closed & X.509 DER CN Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_ctl::fleet::{build_and_sign_envelope, send_signed_envelope, send_signed_envelope_psk};
use openuwf_protocol::config::FleetTransportMode;
use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::telemetry::RemoteCommandResult;
use openuwf_protocol::{MtlsConfig, OuwfError, RemoteFleetCommand, SignedCommandEnvelope};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::parse_subject_cn_from_cert_der;
use openuwf_service::telemetry::{
    ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard, SignatureVerifier,
};

use crate::common::{
    build_mock_x509_der, create_temp_test_dir, create_test_beacon, create_test_coordinator,
};

#[test]
fn test_mtls_management_server_auth_and_dispatch() {
    let mtls = MtlsConfig {
        enabled: true,
        transport_mode: FleetTransportMode::Mtls,
        require_client_cert: true,
        allowed_client_common_names: vec![String::from("console.university.edu")],
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coordinator = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coordinator.clone(), "LAB-PC-04");

    let secret = b"fleet-signing-secret-key".to_vec();
    let signer = KeyedSha256Verifier::new(secret.clone());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret)),
        backend.clone(),
        coordinator,
        beacon,
    );

    let now = 1_700_000_000;
    let valid_cert = ClientCertIdentity {
        common_name: String::from("console.university.edu"),
        fingerprint_sha256: String::from("abcd"),
    };
    let rogue_cert = ClientCertIdentity {
        common_name: String::from("rogue.attacker.local"),
        fingerprint_sha256: String::from("0000"),
    };

    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::ThawForReboots { count: 3 },
        issued_at_utc: now,
        nonce: 1,
        signer_key_id: String::from("key-1"),
        signature_hex: String::new(),
    };
    signer.sign(&mut env);

    // 1. Rogue CN rejected
    assert!(matches!(
        server.handle_envelope(Some(&rogue_cert), &env, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    // 2. Missing cert rejected
    assert!(matches!(
        server.handle_envelope(None, &env, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    // 3. Valid CN & valid signature succeeds
    let res = server
        .handle_envelope(Some(&valid_cert), &env, now)
        .unwrap();
    assert!(res.accepted);
    assert_eq!(*backend.thaw_reboots_remaining.read().unwrap(), 3);

    // 4. Tampered signature rejected
    let mut bad_env = SignedCommandEnvelope {
        command: RemoteFleetCommand::ApplyLockdown {
            profile: LockdownProfile::default(),
        },
        issued_at_utc: now,
        nonce: 2,
        signer_key_id: String::from("key-1"),
        signature_hex: String::from("tampered"),
    };
    assert!(matches!(
        server.handle_envelope(Some(&valid_cert), &bad_env, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    // 5. QueryTelemetry returns live snapshot
    bad_env.nonce = 3;
    bad_env.command = RemoteFleetCommand::QueryTelemetry;
    signer.sign(&mut bad_env);
    let qres = server
        .handle_envelope(Some(&valid_cert), &bad_env, now)
        .unwrap();
    assert!(qres.accepted);
    assert_eq!(qres.telemetry.unwrap().hostname, "LAB-PC-04");
}

#[test]
fn test_mtls_empty_cn_allowlist_and_future_skew_rejected() {
    let guard = ReplayGuard::new(60);
    let now = 1_700_000_000;
    // Future skew > 60s rejected
    assert!(matches!(
        guard.validate(now + 120, 99, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    let mut mtls = MtlsConfig {
        enabled: true,
        transport_mode: FleetTransportMode::Mtls,
        require_client_cert: true,
        ..Default::default()
    };
    mtls.allowed_client_common_names.clear(); // Empty allowlist must deny all certs

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "HOST");
    let verifier = KeyedSha256Verifier::new(b"key".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"key".to_vec())),
        backend,
        coord,
        beacon,
    );

    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: now,
        nonce: 1,
        signer_key_id: String::from("k1"),
        signature_hex: String::new(),
    };
    verifier.sign(&mut env);

    let cert = ClientCertIdentity {
        common_name: String::from("any-client"),
        fingerprint_sha256: String::from("aa"),
    };
    assert!(matches!(
        server.handle_envelope(Some(&cert), &env, now),
        Err(OuwfError::AuthenticationFailed)
    ));
}

#[test]
fn test_telemetry_commands_authenticated_dispatch() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "host");

    let mtls = MtlsConfig {
        enabled: true,
        require_client_cert: false,
        ..Default::default()
    };
    let verifier = KeyedSha256Verifier::new(b"k".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"k".to_vec())),
        backend,
        coord,
        beacon,
    );
    let cert = ClientCertIdentity {
        common_name: String::from("ops"),
        fingerprint_sha256: String::from("fp"),
    };

    for (nonce, cmd) in [
        (
            1,
            RemoteFleetCommand::SetProtection {
                enable: true,
                immediate: false,
            },
        ),
        (
            2,
            RemoteFleetCommand::ApplyLockdown {
                profile: LockdownProfile::default(),
            },
        ),
        (3, RemoteFleetCommand::ReleaseLockdown { auth_token: None }),
        (
            4,
            RemoteFleetCommand::RebootWorkstation { delay_seconds: 5 },
        ),
    ] {
        let mut env = SignedCommandEnvelope {
            command: cmd,
            issued_at_utc: 1000,
            nonce,
            signer_key_id: String::from("k"),
            signature_hex: String::new(),
        };
        verifier.sign(&mut env);
        assert!(
            server
                .handle_envelope(Some(&cert), &env, 1000)
                .unwrap()
                .accepted
        );
    }
}

#[test]
fn test_fleet_server_tcp_loop_stops_cleanly() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "HOST");

    let mtls = MtlsConfig {
        enabled: true,
        require_client_cert: false,
        ..Default::default()
    };
    let verifier = KeyedSha256Verifier::new(b"tcp-test-key".to_vec());
    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"tcp-test-key".to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let srv_handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: now,
        nonce: 777,
        signer_key_id: String::from("ops"),
        signature_hex: String::new(),
    };
    verifier.sign(&mut env);

    let mut stream = TcpStream::connect(addr).unwrap();
    let mut bytes = serde_json::to_vec(&env).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let res: RemoteCommandResult = serde_json::from_str(line.trim()).unwrap();
    assert!(res.accepted);
    assert!(res.telemetry.is_some());

    stop.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap();
}

#[test]
fn test_fleet_hmac_fail_closed_psk_default_cert_and_disabled_drop() {
    // 1. Empty key verifier must fail closed even when attacker signs with empty key
    let empty_verifier = KeyedSha256Verifier::new(Vec::new());
    assert!(!empty_verifier.is_configured());
    let forged_empty = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-empty",
        b"",
        1000,
        1,
    );
    assert!(!empty_verifier.verify(&forged_empty));

    // 2. PskAead must work with MtlsConfig::default() (require_client_cert = true untouched!)
    let temp_dir = create_temp_test_dir("psk_default_cert");
    let psk_path = temp_dir.join("fleet.key");
    let psk = [0x44u8; 32];
    fs::write(&psk_path, psk).unwrap();

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "PSK-DEFAULT-CERT");

    let mut psk_mtls = MtlsConfig::default();
    assert!(psk_mtls.require_client_cert); // stays true by default
    psk_mtls.enabled = true;
    psk_mtls.transport_mode = FleetTransportMode::PskAead;
    psk_mtls.psk_key_path = psk_path.to_string_lossy().into_owned();

    let server = Arc::new(MtlsManagementServer::new(
        psk_mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"hmac-fleet-secret".to_vec())),
        backend.clone(),
        coord.clone(),
        beacon.clone(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let env: SignedCommandEnvelope = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-psk",
        b"hmac-fleet-secret",
        now,
        10,
    );
    let res = send_signed_envelope_psk(&addr.to_string(), &env, &psk, 5).unwrap();
    assert!(res.accepted);
    assert_eq!(res.telemetry.unwrap().hostname, "PSK-DEFAULT-CERT");

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&temp_dir);

    // 3. Disabled mode on serve_on_listener must refuse/drop TCP connections instead of cleartext execution
    let disabled_mtls = MtlsConfig {
        enabled: true,
        transport_mode: FleetTransportMode::Disabled,
        ..Default::default()
    };
    let disabled_server = Arc::new(MtlsManagementServer::new(
        disabled_mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"hmac-fleet-secret".to_vec())),
        backend,
        coord,
        beacon,
    ));
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let handle2 = {
        let srv = disabled_server.clone();
        let st = stop2.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener2, &st))
    };
    assert!(send_signed_envelope(&addr2.to_string(), &env, 2).is_err());
    stop2.store(true, Ordering::SeqCst);
    handle2.join().unwrap();
}

#[test]
fn test_der_subject_cn_ignores_issuer_and_extension_spoofing() {
    // 1. Trailing extension containing raw CN OID for "spoof-admin" MUST NOT overwrite Subject CN
    let cert_spoof_ext = build_mock_x509_der(
        true,
        Some("ca-issuer"),
        Some("student-kiosk"),
        Some("spoof-admin"),
    );
    assert_eq!(
        parse_subject_cn_from_cert_der(&cert_spoof_ext).as_deref(),
        Some("student-kiosk")
    );

    // 2. Missing Subject CN MUST return None even when Issuer CN and Extension CN exist
    let cert_no_subj_cn = build_mock_x509_der(true, Some("ca-admin"), None, Some("spoof-admin"));
    assert_eq!(parse_subject_cn_from_cert_der(&cert_no_subj_cn), None);

    // 3. v1 certificate without explicit [0] version tag also parses Subject CN cleanly
    let cert_v1 = build_mock_x509_der(false, Some("ca"), Some("kiosk-v1"), None);
    assert_eq!(
        parse_subject_cn_from_cert_der(&cert_v1).as_deref(),
        Some("kiosk-v1")
    );

    // 4. Truncated/non-DER garbage fails cleanly
    assert_eq!(parse_subject_cn_from_cert_der(&[0x30, 0x80, 0x00]), None);
    assert_eq!(parse_subject_cn_from_cert_der(&[]), None);
}

#[test]
fn test_der_parser_adversarial_fuzz_corpus_no_panic() {
    // Exercises malformed BER/DER length octets, deeply nested tags, and arbitrary bit patterns.
    let samples: Vec<Vec<u8>> = vec![
        vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF],
        vec![0x30, 0x81, 0x00, 0x06, 0x03, 0x55, 0x04, 0x03],
        vec![0xFF; 64],
        (0u8..=255u8).collect(),
        vec![0x30, 0x20, 0xA0, 0x82, 0x10, 0x00, 0x31, 0x00],
    ];
    for sample in samples {
        let _ = parse_subject_cn_from_cert_der(&sample);
    }
}
