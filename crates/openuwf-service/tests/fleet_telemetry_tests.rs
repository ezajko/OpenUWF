//! Fleet Telemetry UDP Beacon & mTLS 1.3 Remote Management Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::{
    FleetHeartbeatPacket, MtlsConfig, OuwfError, RemoteFleetCommand, SignedCommandEnvelope,
    TelemetryConfig,
};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::lockdown::{
    MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine, MockPeripheralEngine,
    MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine, MockWorkspaceManager,
    StandardLockdownCoordinator,
};
use openuwf_service::{
    ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard, UdpTelemetryBeacon,
};

fn build_test_beacon(
    cfg: TelemetryConfig,
) -> (Arc<MockWriteFilterBackend>, Arc<UdpTelemetryBeacon>) {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coordinator = Arc::new(Mutex::new(StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        cfg,
        backend.clone(),
        coordinator,
        String::from("LAB-PC-04"),
        String::from("127.0.0.1"),
        String::from("00:15:5D:01:2A:8C"),
    ));
    (backend, beacon)
}

#[test]
fn test_udp_telemetry_beacon_loopback_emit_and_receive() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let local_addr = listener.local_addr().unwrap();

    let mut cfg = TelemetryConfig::default();
    cfg.beacon_enabled = true;
    cfg.unicast_targets = vec![local_addr.to_string()];

    let (_backend, beacon) = build_test_beacon(cfg);
    let sent = beacon.emit_once().unwrap();
    assert_eq!(sent, 1);

    let mut buf = [0u8; 4096];
    let (n, _) = listener.recv_from(&mut buf).unwrap();
    let packet: FleetHeartbeatPacket = serde_json::from_slice(&buf[..n]).unwrap();
    assert_eq!(packet.hostname, "LAB-PC-04");
    assert_eq!(packet.filter_state, "FROZEN");
    assert_eq!(packet.lockdown_state, "UNLOCKED");
}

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
fn test_mtls_management_server_auth_and_dispatch() {
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.transport_mode = openuwf_protocol::config::FleetTransportMode::Mtls;
    mtls.require_client_cert = true;
    mtls.allowed_client_common_names = vec![String::from("console.university.edu")];

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coordinator = Arc::new(Mutex::new(StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        TelemetryConfig::default(),
        backend.clone(),
        coordinator.clone(),
        String::from("LAB-PC-04"),
        String::from("127.0.0.1"),
        String::from("00:15:5D:01:2A:8C"),
    ));

    let secret = b"fleet-signing-secret-key".to_vec();
    let signer = KeyedSha256Verifier::new(secret.clone());
    let server = MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret)),
        backend.clone(),
        coordinator.clone(),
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
