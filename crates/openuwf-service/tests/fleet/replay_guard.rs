//! Fleet Command Replay Guard & Bounded Server Line Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use openuwf_protocol::config::MtlsConfig;
use openuwf_protocol::telemetry::{RemoteFleetCommand, SignedCommandEnvelope};
use openuwf_protocol::OuwfError;
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::telemetry::{
    ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard,
};

use crate::common::{create_test_beacon, create_test_coordinator};

#[test]
fn test_replay_guard_rejects_skew_and_duplicate_nonces() {
    let guard = ReplayGuard::new(60);
    let now = 1_700_000_000;

    // Valid timestamp & fresh nonce
    assert!(guard.validate(now - 10, 1001, now).is_ok());

    // Duplicate nonce rejected
    assert!(matches!(
        guard.validate(now - 5, 1001, now),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Stale timestamp beyond skew rejected
    assert!(matches!(
        guard.validate(now - 120, 1002, now),
        Err(OuwfError::AuthenticationFailed)
    ));
}

#[test]
fn test_replay_guard_no_nonce_burn_on_bad_sig_and_evicts_expired() {
    let guard = ReplayGuard::new(10);
    assert!(guard.validate(100, 42, 105).is_ok());
    // Replay within window fails
    assert!(matches!(
        guard.validate(100, 42, 105),
        Err(OuwfError::AuthenticationFailed)
    ));
    // After skew window elapses, nonce 42 was evicted and may be reused with fresh timestamp
    assert!(guard.validate(120, 42, 120).is_ok());

    // Tampered signature must NOT burn nonce 99
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "host");
    let mtls = MtlsConfig {
        enabled: true,
        require_client_cert: false,
        ..Default::default()
    };
    let verifier = KeyedSha256Verifier::new(b"fleet-key".to_vec());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"fleet-key".to_vec())),
        backend,
        coord,
        beacon,
    );

    let mut env = SignedCommandEnvelope {
        command: RemoteFleetCommand::QueryTelemetry,
        issued_at_utc: 1000,
        nonce: 99,
        signer_key_id: String::from("k1"),
        signature_hex: String::from("0000bad"),
    };
    let cert = ClientCertIdentity {
        common_name: String::from("admin"),
        fingerprint_sha256: String::from("fp"),
    };
    assert!(matches!(
        server.handle_envelope(Some(&cert), &env, 1000),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Legitimate signed envelope with the same nonce 99 must still succeed
    verifier.sign(&mut env);
    assert!(server.handle_envelope(Some(&cert), &env, 1000).is_ok());
}

#[test]
fn test_replay_guard_future_skew_cap_nonce_limit_and_bounded_server_line() {
    // 1. Future skew strictly capped (5s) & active nonce table bounded (3)
    let guard = ReplayGuard::with_limits(60, 5, 3);
    let now = 1_700_000_000;
    assert!(guard.validate(now + 5, 1, now).is_ok());
    assert!(matches!(
        guard.validate(now + 6, 2, now),
        Err(OuwfError::AuthenticationFailed)
    ));
    assert!(guard.validate(now, 2, now).is_ok());
    assert!(guard.validate(now, 3, now).is_ok());
    // 4th distinct nonce within active window fails closed (max_tracked_nonces == 3)
    assert!(matches!(
        guard.validate(now, 4, now),
        Err(OuwfError::AuthenticationFailed)
    ));
    // Once nonces expire past skew window, capacity frees cleanly
    assert!(guard.validate(now + 61, 4, now + 61).is_ok());

    // 2. Server read_bounded_line drops > max_frame_bytes line without OOM or executing
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend.clone(), coord.clone(), "BOUNDED");
    let mtls = MtlsConfig {
        enabled: true,
        require_client_cert: false,
        ..Default::default()
    };
    let server = Arc::new(
        MtlsManagementServer::new(
            mtls,
            60,
            Box::new(KeyedSha256Verifier::new(b"secret".to_vec())),
            backend,
            coord,
            beacon,
        )
        .with_max_frame_bytes(1024),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let srv_handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    let mut conn = TcpStream::connect(addr).unwrap();
    let oversized = vec![b'x'; 4096];
    let _ = conn.write_all(&oversized);
    let _ = conn.shutdown(std::net::Shutdown::Write);
    let mut reply_buf = Vec::new();
    let _ = std::io::Read::read_to_end(&mut conn, &mut reply_buf);
    assert!(
        reply_buf.is_empty(),
        "oversized TCP request must be dropped"
    );

    stop.store(true, Ordering::SeqCst);
    srv_handle.join().unwrap();
}
