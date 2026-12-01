//! Cross-Crate End-to-End & Negative Edge-Case Tests
//!
//! Verifies real wire-format, signing, TCP/UDP transport, and session-token
//! compatibility between `openuwf-ctl`, `openuwf-protocol`, and `openuwf-service`.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::{execute_command, EXIT_AUTH_FAILED, EXIT_GENERAL_ERROR, EXIT_SUCCESS};
use openuwf_ctl::fleet::{
    build_and_sign_envelope, current_unix_utc, discover_beacons, send_signed_envelope,
};
use openuwf_ctl::transport::IpcTransport;
use openuwf_protocol::config::{AuthConfig, MaintenanceConfig, MtlsConfig, OpenUwfConfig};
use openuwf_protocol::ipc::{
    decode_header, decode_payload, encode_frame, IpcMessageType, IpcRequest, IpcResponse,
    OUWF_IPC_FRAME_HEADER_SIZE,
};
use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::telemetry::{RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope};
use openuwf_protocol::OuwfError;
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::dispatcher::IpcDispatcher;
use openuwf_service::lockdown::{
    MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine, MockPeripheralEngine,
    MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine, MockWorkspaceManager,
    StandardLockdownCoordinator,
};
use openuwf_service::maintenance::MaintenanceRunner;
use openuwf_service::service::OpenUwfService;
use openuwf_service::telemetry::{KeyedSha256Verifier, MtlsManagementServer, UdpTelemetryBeacon};

fn make_coord() -> StandardLockdownCoordinator {
    StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(MockWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )
}

#[test]
fn test_e2e_ctl_fleet_send_against_service_tcp_listener() {
    let secret = b"shared-lab-fleet-key";
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coord()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        Default::default(),
        backend.clone(),
        coord.clone(),
        String::from("LAB-PC-01"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:55"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;

    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret.to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    let now = current_unix_utc();
    for (idx, cmd) in [
        RemoteFleetCommand::QueryTelemetry,
        RemoteFleetCommand::SetProtection {
            enable: true,
            immediate: true,
        },
        RemoteFleetCommand::ApplyLockdown {
            profile: LockdownProfile::default(),
        },
        RemoteFleetCommand::ReleaseLockdown { auth_token: None },
        RemoteFleetCommand::RebootWorkstation { delay_seconds: 10 },
    ]
    .into_iter()
    .enumerate()
    {
        let env = build_and_sign_envelope(cmd, "linux-ctl", secret, now, idx as u64 + 1);
        let res = send_signed_envelope(&addr.to_string(), &env, 5).unwrap();
        assert!(res.accepted, "command #{idx} rejected: {}", res.message);
    }

    // Wrong secret from ouwfctl CLI must be rejected with EXIT_GENERAL_ERROR
    let cli_bad = Cli::try_parse_from([
        "ouwfctl",
        "fleet",
        "send",
        "--target",
        &addr.to_string(),
        "--secret",
        "wrong-key",
        "--action",
        "query",
    ])
    .unwrap();
    let mut dummy_ipc = openuwf_ctl::transport::MockIpcTransport::new(vec![]);
    let bad_res = execute_command(&cli_bad, &mut dummy_ipc);
    assert_eq!(bad_res.exit_code, EXIT_GENERAL_ERROR);

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn test_e2e_service_tcp_negative_malformed_json_eof_and_bad_sig() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coord()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        Default::default(),
        backend.clone(),
        coord.clone(),
        String::from("LAB-PC-02"),
        String::from("127.0.0.1"),
        String::from("00:11:22:33:44:66"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.require_client_cert = false;

    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(b"k".to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_cleartext_loopback_for_tests(listener, &st))
    };

    // 1. Immediate EOF (empty connection) -> server must not crash or exit
    {
        let stream = TcpStream::connect(addr).unwrap();
        drop(stream);
    }

    // 2. Malformed JSON -> accepted: false
    {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(b"{not-valid-json\n").unwrap();
        stream.flush().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let res: RemoteCommandResult = serde_json::from_str(line.trim()).unwrap();
        assert!(!res.accepted);
    }

    // 3. Tampered signature -> accepted: false
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let env = SignedCommandEnvelope {
            command: RemoteFleetCommand::QueryTelemetry,
            issued_at_utc: now,
            nonce: 999,
            signer_key_id: String::from("ops"),
            signature_hex: String::from("deadbeef"),
        };
        let res = send_signed_envelope(&addr.to_string(), &env, 5).unwrap();
        assert!(!res.accepted);
    }

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
}

#[test]
fn test_e2e_ctl_to_service_ipc_wire_framing_with_session() {
    struct WireIpcTransport {
        dispatcher: Arc<IpcDispatcher>,
        seq: u32,
    }
    impl IpcTransport for WireIpcTransport {
        fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
            self.seq += 1;
            let frame = encode_frame(IpcMessageType::Request, self.seq, request)
                .map_err(OuwfError::Protocol)?;
            let hdr = decode_header(
                frame[..OUWF_IPC_FRAME_HEADER_SIZE]
                    .try_into()
                    .expect("16-byte header"),
            )
            .map_err(OuwfError::Protocol)?;
            let decoded_req: IpcRequest =
                decode_payload(&hdr, &frame[OUWF_IPC_FRAME_HEADER_SIZE..])
                    .map_err(OuwfError::Protocol)?;

            let resp = match self.dispatcher.dispatch(&decoded_req) {
                Ok(r) => r,
                Err(OuwfError::AuthenticationFailed) => IpcResponse::Error {
                    code: 401,
                    message: String::from("Authentication failed"),
                },
                Err(e) => IpcResponse::Error {
                    code: 1,
                    message: e.to_string(),
                },
            };

            let resp_frame = encode_frame(IpcMessageType::Response, self.seq, &resp)
                .map_err(OuwfError::Protocol)?;
            let resp_hdr = decode_header(
                resp_frame[..OUWF_IPC_FRAME_HEADER_SIZE]
                    .try_into()
                    .expect("16-byte resp header"),
            )
            .map_err(OuwfError::Protocol)?;
            decode_payload(&resp_hdr, &resp_frame[OUWF_IPC_FRAME_HEADER_SIZE..])
                .map_err(OuwfError::Protocol)
        }
    }

    let mut auth_cfg = AuthConfig::default();
    auth_cfg.pbkdf2_iterations = openuwf_protocol::MIN_PBKDF2_ITERATIONS;
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let coord = Arc::new(Mutex::new(make_coord()));
    let dispatcher = Arc::new(
        IpcDispatcher::new(backend, maintenance, auth_cfg)
            .with_passphrase("wire-secret", [0x24; 16])
            .unwrap()
            .with_lockdown(coord),
    );
    let mut transport = WireIpcTransport { dispatcher, seq: 0 };

    // Unauthenticated privileged CLI command must return EXIT_AUTH_FAILED
    let cli_unauth = Cli::try_parse_from(["ouwfctl", "enable"]).unwrap();
    assert_eq!(
        execute_command(&cli_unauth, &mut transport).exit_code,
        EXIT_AUTH_FAILED
    );

    // Authenticated privileged CLI commands over binary postcard wire framing must succeed
    for args in [
        &["ouwfctl", "--password", "wire-secret", "enable", "--now"][..],
        &[
            "ouwfctl",
            "--password",
            "wire-secret",
            "volume",
            "protect",
            "D",
        ][..],
        &[
            "ouwfctl",
            "--password",
            "wire-secret",
            "exclude",
            "add",
            r"C:\Temp",
        ][..],
        &[
            "ouwfctl",
            "--password",
            "wire-secret",
            "commit",
            r"C:\Temp\a.txt",
        ][..],
        &[
            "ouwfctl",
            "--password",
            "wire-secret",
            "lock",
            "apply",
            "--profile",
            "default",
        ][..],
        &["ouwfctl", "--password", "wire-secret", "lock", "release"][..],
    ] {
        let cli = Cli::try_parse_from(args).unwrap();
        let res = execute_command(&cli, &mut transport);
        assert_eq!(
            res.exit_code, EXIT_SUCCESS,
            "failed for {args:?}: {}",
            res.message
        );
    }
}

#[test]
fn test_e2e_expired_with_session_and_full_privileged_matrix() {
    use openuwf_protocol::{compute_challenge_proof, MIN_PBKDF2_ITERATIONS};

    let mut zero_ttl_auth = AuthConfig::default();
    zero_ttl_auth.session_ttl_seconds = 0;
    zero_ttl_auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher_expired =
        IpcDispatcher::new(backend.clone(), maintenance.clone(), zero_ttl_auth)
            .with_passphrase("ttl-pass", [0x35; 16])
            .unwrap();

    let (exp_nonce, exp_salt, exp_iters) = match dispatcher_expired
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        _ => panic!("expected AuthChallenge"),
    };
    let exp_mac = compute_challenge_proof("ttl-pass", &exp_nonce, &exp_salt, exp_iters);
    let expired_tok = match dispatcher_expired
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: exp_nonce,
            response_mac: exp_mac,
        })
        .unwrap()
    {
        IpcResponse::Authenticated { session_token, .. } => session_token,
        _ => panic!("expected Authenticated"),
    };

    // Expired token inside WithSession must be rejected
    assert!(matches!(
        dispatcher_expired.dispatch(&IpcRequest::WithSession {
            session_token: expired_tok,
            request: Box::new(IpcRequest::SetProtection {
                enable: true,
                immediate: false
            }),
        }),
        Err(OuwfError::AuthenticationFailed)
    ));

    // Full privileged request matrix against valid dispatcher
    let coord = Arc::new(Mutex::new(make_coord()));
    let mut valid_auth = AuthConfig::default();
    valid_auth.pbkdf2_iterations = MIN_PBKDF2_ITERATIONS;
    let dispatcher = IpcDispatcher::new(backend, maintenance, valid_auth)
        .with_passphrase("ttl-pass", [0x36; 16])
        .unwrap()
        .with_lockdown(coord);

    let (nonce, salt, iters) = match dispatcher
        .dispatch(&IpcRequest::RequestAuthChallenge)
        .unwrap()
    {
        IpcResponse::AuthChallenge {
            challenge_nonce,
            salt,
            iterations,
        } => (challenge_nonce, salt, iterations),
        _ => panic!("expected AuthChallenge"),
    };
    let mac = compute_challenge_proof("ttl-pass", &nonce, &salt, iters);
    let valid_tok = match dispatcher
        .dispatch(&IpcRequest::AuthResponse {
            challenge_nonce: nonce,
            response_mac: mac,
        })
        .unwrap()
    {
        IpcResponse::Authenticated { session_token, .. } => session_token,
        _ => panic!("expected Authenticated"),
    };

    let privileged_reqs = [
        IpcRequest::SetProtection {
            enable: true,
            immediate: false,
        },
        IpcRequest::ThawForReboots { count: 1 },
        IpcRequest::ProtectVolume { drive_letter: 'D' },
        IpcRequest::UnprotectVolume { drive_letter: 'D' },
        IpcRequest::CommitFile {
            file_path: String::from(r"C:\Temp\f.txt"),
        },
        IpcRequest::AddExclusion {
            path: String::from(r"C:\Excl"),
        },
        IpcRequest::RemoveExclusion {
            path: String::from(r"C:\Excl"),
        },
        IpcRequest::TriggerMaintenance {
            profile_name: String::from("default"),
        },
        IpcRequest::ApplyLockdownProfile {
            profile: LockdownProfile::default(),
        },
        IpcRequest::ReleaseLockdown { auth_token: None },
    ];

    for req in privileged_reqs {
        assert!(
            matches!(
                dispatcher.dispatch(&req),
                Err(OuwfError::AuthenticationFailed)
            ),
            "unauthenticated {req:?} should fail"
        );
        assert!(
            dispatcher
                .dispatch(&IpcRequest::WithSession {
                    session_token: valid_tok,
                    request: Box::new(req.clone()),
                })
                .is_ok(),
            "authenticated {req:?} should succeed"
        );
    }
}

#[test]
fn test_e2e_openuwf_service_spawn_telemetry_loops_and_udp_discover() {
    use openuwf_protocol::config::FleetTransportMode;

    // Reserve ephemeral UDP & TCP ports
    let udp_probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_probe.local_addr().unwrap();
    drop(udp_probe);

    let tcp_probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_probe.local_addr().unwrap().port();
    drop(tcp_probe);

    let mut cfg = OpenUwfConfig::default();
    // Even with mtls.enabled = true, FleetTransportMode::Disabled MUST NOT bind a TCP listener
    cfg.mtls.enabled = true;
    cfg.mtls.transport_mode = FleetTransportMode::Disabled;
    cfg.mtls.listen_address = String::from("127.0.0.1");
    cfg.mtls.listen_port = tcp_port;
    cfg.telemetry.beacon_enabled = true;
    cfg.telemetry.multicast_group.clear();
    cfg.telemetry.unicast_targets = vec![udp_addr.to_string()];
    cfg.telemetry.heartbeat_interval_seconds = 1;

    let svc = OpenUwfService::new(cfg.clone(), true);

    // Spawn discovery listener before starting service loops so the first UDP beacon is captured
    let udp_str = udp_addr.to_string();
    let discover_handle = std::thread::spawn(move || discover_beacons(&udp_str, None, 1500, 5));
    std::thread::sleep(Duration::from_millis(50));

    let loop_handles = svc.spawn_telemetry_loops();
    // Disabled mode must spawn only the UDP beacon loop (1 handle), never a cleartext TCP listener
    assert_eq!(loop_handles.len(), 1);
    assert!(
        TcpStream::connect(format!("127.0.0.1:{tcp_port}")).is_err(),
        "Disabled mode must not open TCP listener"
    );

    let found = discover_handle.join().unwrap().unwrap();
    assert!(
        !found.is_empty(),
        "expected at least one UDP FleetHeartbeatPacket from OpenUwfService"
    );

    svc.stop();
    for h in loop_handles {
        h.join().unwrap();
    }

    // PskAead mode DOES spawn both UDP beacon + TCP listener (2 handles)
    let tcp_probe2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port2 = tcp_probe2.local_addr().unwrap().port();
    drop(tcp_probe2);
    cfg.mtls.transport_mode = FleetTransportMode::PskAead;
    cfg.mtls.listen_port = tcp_port2;
    let svc2 = OpenUwfService::new(cfg, true);
    let handles2 = svc2.spawn_telemetry_loops();
    assert_eq!(handles2.len(), 2);
    svc2.stop();
    for h in handles2 {
        h.join().unwrap();
    }
}

#[test]
fn test_e2e_fleet_psk_aead_chacha20poly1305_roundtrip_and_wrong_key_rejected() {
    use openuwf_ctl::fleet::{parse_psk_key, send_signed_envelope_psk};
    use openuwf_protocol::config::FleetTransportMode;

    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_psk_test_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);
    let psk_path = temp_dir.join("fleet.key");
    let psk_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    std::fs::write(&psk_path, psk_hex).unwrap();
    let psk = parse_psk_key(psk_hex.as_bytes()).unwrap();

    let secret = b"psk-signing-secret";
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coord()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        Default::default(),
        backend.clone(),
        coord.clone(),
        String::from("PSK-NODE-01"),
        String::from("127.0.0.1"),
        String::from("AA:BB:CC:DD:EE:01"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.transport_mode = FleetTransportMode::PskAead;
    mtls.require_client_cert = false;
    mtls.psk_key_path = psk_path.to_string_lossy().into_owned();

    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret.to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
    };

    let now = current_unix_utc();
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-key",
        secret,
        now,
        1,
    );
    let res = send_signed_envelope_psk(&addr.to_string(), &env, &psk, 5).unwrap();
    assert!(res.accepted);
    assert_eq!(res.telemetry.unwrap().hostname, "PSK-NODE-01");

    // Wrong PSK must fail ChaCha20-Poly1305 authentication
    let wrong_psk = [0xFFu8; 32];
    let err = send_signed_envelope_psk(&addr.to_string(), &env, &wrong_psk, 2);
    assert!(err.is_err());

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_e2e_fleet_mtls_rustls_client_cert_verification_and_cn_allowlist() {
    use openuwf_ctl::fleet::send_signed_envelope_mtls;
    use openuwf_protocol::config::FleetTransportMode;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_mtls_test_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);

    // 1. Generate ephemeral CA
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "OpenUWF Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // 2. Generate server cert signed by CA for "localhost"
    let mut srv_params = CertificateParams::new(vec![String::from("localhost")]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // 3. Generate allowed client cert ("admin-console") and disallowed client cert ("rogue-node")
    let mut ok_cli_params = CertificateParams::default();
    ok_cli_params
        .distinguished_name
        .push(DnType::CommonName, "admin-console");
    let ok_cli_key = KeyPair::generate().unwrap();
    let ok_cli_cert = ok_cli_params
        .signed_by(&ok_cli_key, &ca_cert, &ca_key)
        .unwrap();

    let mut bad_cli_params = CertificateParams::default();
    bad_cli_params
        .distinguished_name
        .push(DnType::CommonName, "rogue-node");
    let bad_cli_key = KeyPair::generate().unwrap();
    let bad_cli_cert = bad_cli_params
        .signed_by(&bad_cli_key, &ca_cert, &ca_key)
        .unwrap();

    let ca_path = temp_dir.join("ca.pem");
    let srv_cert_path = temp_dir.join("server.pem");
    let srv_key_path = temp_dir.join("server.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();

    let secret = b"mtls-signing-secret";
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coord()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        Default::default(),
        backend.clone(),
        coord.clone(),
        String::from("MTLS-NODE-01"),
        String::from("127.0.0.1"),
        String::from("AA:BB:CC:DD:EE:02"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.transport_mode = FleetTransportMode::Mtls;
    mtls.require_client_cert = true;
    mtls.ca_certificate_path = ca_path.to_string_lossy().into_owned();
    mtls.server_certificate_path = srv_cert_path.to_string_lossy().into_owned();
    mtls.server_private_key_path = srv_key_path.to_string_lossy().into_owned();
    mtls.allowed_client_common_names = vec![String::from("admin-console")];

    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret.to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
    };

    let now = current_unix_utc();
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-key",
        secret,
        now,
        1,
    );
    let ok_res = send_signed_envelope_mtls(
        &addr.to_string(),
        "localhost",
        &env,
        ca_cert.pem().as_bytes(),
        Some(ok_cli_cert.pem().as_bytes()),
        Some(ok_cli_key.serialize_pem().as_bytes()),
        5,
    )
    .unwrap();
    assert!(ok_res.accepted);
    assert_eq!(ok_res.telemetry.unwrap().hostname, "MTLS-NODE-01");

    // Disallowed CN passes TLS CA verification but is rejected by authorize_client()
    let env2 = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-key",
        secret,
        now,
        2,
    );
    let denied_res = send_signed_envelope_mtls(
        &addr.to_string(),
        "localhost",
        &env2,
        ca_cert.pem().as_bytes(),
        Some(bad_cli_cert.pem().as_bytes()),
        Some(bad_cli_key.serialize_pem().as_bytes()),
        5,
    )
    .unwrap();
    assert!(!denied_res.accepted);

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_e2e_deep_freeze_prepare_thaw_space_registers_c_drive_passthrough_extents() {
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};
    use openuwf_service::{OpenUwfService, ThawSpaceState};

    let mut cfg = OpenUwfConfig::default();
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 512,
        auto_mount: true,
    };

    let svc = OpenUwfService::new(cfg.clone(), true);
    assert_eq!(svc.protection_mode(), ProtectionMode::DeepFreeze);
    assert!(svc.is_thaw_space_active());

    let state = svc.prepare_thaw_space().unwrap();
    match state {
        ThawSpaceState::Attached {
            drive_letter,
            size_mb,
            extents,
            ..
        } => {
            assert_eq!(drive_letter, 'T');
            assert_eq!(size_mb, 512);
            assert!(!extents.is_empty());
        }
        other => panic!("expected Attached ThawSpaceState, got {other:?}"),
    }

    // Detach transitions cleanly back to Detached
    assert_eq!(
        svc.backend.get_passthrough_extents(),
        vec![('C', 100_000, 512 * 2048)]
    );
    svc.thaw_space.detach(&cfg.thaw_space).unwrap();
    assert!(matches!(
        svc.thaw_space.status(&cfg.thaw_space).unwrap(),
        ThawSpaceState::Detached { .. }
    ));

    // Unprotected host drive D: does NOT register passthrough extents on C:
    let mut cfg_d = cfg.clone();
    cfg_d.thaw_space.vhdx_path = String::from(r"D:\OpenUWF\thawspace.vhdx");
    let svc_d = OpenUwfService::new(cfg_d, true);
    assert!(matches!(
        svc_d.prepare_thaw_space().unwrap(),
        ThawSpaceState::Attached { .. }
    ));
    assert!(svc_d.backend.get_passthrough_extents().is_empty());

    // Uwf mode returns ThawSpaceState::Disabled
    let mut cfg_uwf = cfg;
    cfg_uwf.protection_mode = ProtectionMode::Uwf;
    let svc_uwf = OpenUwfService::new(cfg_uwf, true);
    assert_eq!(
        svc_uwf.prepare_thaw_space().unwrap(),
        ThawSpaceState::Disabled
    );
}

#[test]
fn test_e2e_service_apply_startup_lockdown_with_default_lab_profile() {
    use openuwf_protocol::config::OpenUwfConfig;
    use openuwf_protocol::lockdown::LockdownState;
    use openuwf_service::OpenUwfService;

    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_startup_lock_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);
    let lab_raw = include_str!("../../../deploy/profiles/default-lab.toml");
    std::fs::write(temp_dir.join("default-lab.toml"), lab_raw).unwrap();

    // 1. Disabled by default
    let mut cfg = OpenUwfConfig::default();
    cfg.service.profiles_dir = temp_dir.to_string_lossy().into_owned();
    let svc_off = OpenUwfService::new(cfg.clone(), true);
    assert!(!svc_off.apply_startup_lockdown().unwrap());
    assert_eq!(
        svc_off.lockdown.lock().unwrap().current_state(),
        LockdownState::Unlocked
    );

    // 2. Enabled auto_apply_on_boot applies default-lab.toml cleanly
    cfg.lockdown.auto_apply_on_boot = true;
    cfg.lockdown.default_profile = String::from("default-lab");
    let svc_on = OpenUwfService::new(cfg.clone(), true);
    assert!(svc_on.apply_startup_lockdown().unwrap());
    assert!(matches!(
        svc_on.lockdown.lock().unwrap().current_state(),
        LockdownState::Locked { .. }
    ));

    // 3. Missing profile returns an error cleanly
    cfg.lockdown.default_profile = String::from("nonexistent-profile");
    let svc_missing = OpenUwfService::new(cfg, true);
    assert!(svc_missing.apply_startup_lockdown().is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_e2e_mtls_rejects_missing_client_cert_and_untrusted_ca() {
    use openuwf_ctl::fleet::send_signed_envelope_mtls;
    use openuwf_protocol::config::FleetTransportMode;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    let temp_dir = std::env::temp_dir().join(format!(
        "openuwf_mtls_neg_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Trusted CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec![String::from("localhost")]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // Untrusted rogue CA + client cert signed by rogue CA
    let mut rogue_ca_params = CertificateParams::default();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().unwrap();
    let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
    let mut rogue_cli_params = CertificateParams::default();
    rogue_cli_params
        .distinguished_name
        .push(DnType::CommonName, "admin-console");
    let rogue_cli_key = KeyPair::generate().unwrap();
    let rogue_cli_cert = rogue_cli_params
        .signed_by(&rogue_cli_key, &rogue_ca_cert, &rogue_ca_key)
        .unwrap();

    let ca_path = temp_dir.join("ca.pem");
    let srv_cert_path = temp_dir.join("server.pem");
    let srv_key_path = temp_dir.join("server.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();

    let secret = b"mtls-neg-secret";
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(make_coord()));
    let beacon = Arc::new(UdpTelemetryBeacon::new(
        Default::default(),
        backend.clone(),
        coord.clone(),
        String::from("MTLS-NEG"),
        String::from("127.0.0.1"),
        String::from("AA:BB:CC:DD:EE:03"),
    ));
    let mut mtls = MtlsConfig::default();
    mtls.enabled = true;
    mtls.transport_mode = FleetTransportMode::Mtls;
    mtls.require_client_cert = true;
    mtls.ca_certificate_path = ca_path.to_string_lossy().into_owned();
    mtls.server_certificate_path = srv_cert_path.to_string_lossy().into_owned();
    mtls.server_private_key_path = srv_key_path.to_string_lossy().into_owned();
    mtls.allowed_client_common_names = vec![String::from("admin-console")];

    let server = Arc::new(MtlsManagementServer::new(
        mtls,
        60,
        Box::new(KeyedSha256Verifier::new(secret.to_vec())),
        backend,
        coord,
        beacon,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let srv = server.clone();
        let st = stop.clone();
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
    };

    let now = current_unix_utc();
    let env = build_and_sign_envelope(RemoteFleetCommand::QueryTelemetry, "ops", secret, now, 1);

    // 1. No client certificate -> TLS handshake fails
    assert!(send_signed_envelope_mtls(
        &addr.to_string(),
        "localhost",
        &env,
        ca_cert.pem().as_bytes(),
        None,
        None,
        2,
    )
    .is_err());

    // 2. Client certificate signed by untrusted CA -> TLS handshake fails
    assert!(send_signed_envelope_mtls(
        &addr.to_string(),
        "localhost",
        &env,
        ca_cert.pem().as_bytes(),
        Some(rogue_cli_cert.pem().as_bytes()),
        Some(rogue_cli_key.serialize_pem().as_bytes()),
        2,
    )
    .is_err());

    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&temp_dir);
}
