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
use sha2::{Digest, Sha256};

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
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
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
        std::thread::spawn(move || srv.serve_on_listener(listener, &st))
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

    let pass_hash: [u8; 32] = Sha256::digest(b"wire-secret").into();
    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let coord = Arc::new(Mutex::new(make_coord()));
    let dispatcher = Arc::new(
        IpcDispatcher::new(backend, maintenance, AuthConfig::default())
            .with_passphrase_hash(Some(pass_hash))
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
    let pass_hash: [u8; 32] = Sha256::digest(b"ttl-pass").into();
    let mut zero_ttl_auth = AuthConfig::default();
    zero_ttl_auth.session_ttl_seconds = 0;

    let backend = Arc::new(MockWriteFilterBackend::default());
    let maintenance = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let dispatcher_expired =
        IpcDispatcher::new(backend.clone(), maintenance.clone(), zero_ttl_auth)
            .with_passphrase_hash(Some(pass_hash));

    let expired_tok = match dispatcher_expired
        .dispatch(&IpcRequest::Authenticate {
            token_hash: pass_hash,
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
    let dispatcher = IpcDispatcher::new(backend, maintenance, AuthConfig::default())
        .with_passphrase_hash(Some(pass_hash))
        .with_lockdown(coord);

    let valid_tok = match dispatcher
        .dispatch(&IpcRequest::Authenticate {
            token_hash: pass_hash,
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
        IpcRequest::SetExamMode {
            active: false,
            allowed_lms_url: String::new(),
            block_usb_storage: false,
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
    // Reserve ephemeral UDP & TCP ports
    let udp_probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_probe.local_addr().unwrap();
    drop(udp_probe);

    let tcp_probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_probe.local_addr().unwrap().port();
    drop(tcp_probe);

    let mut cfg = OpenUwfConfig::default();
    cfg.mtls.enabled = true;
    cfg.mtls.listen_address = String::from("127.0.0.1");
    cfg.mtls.listen_port = tcp_port;
    cfg.mtls.require_client_cert = false;
    cfg.telemetry.beacon_enabled = true;
    cfg.telemetry.multicast_group.clear();
    cfg.telemetry.unicast_targets = vec![udp_addr.to_string()];
    cfg.telemetry.heartbeat_interval_seconds = 1;

    let svc = OpenUwfService::new(cfg, true);

    // Spawn discovery listener before starting service loops so the first UDP beacon is captured
    let udp_str = udp_addr.to_string();
    let discover_handle = std::thread::spawn(move || discover_beacons(&udp_str, None, 1500, 5));
    std::thread::sleep(Duration::from_millis(50));

    let loop_handles = svc.spawn_telemetry_loops();
    assert_eq!(loop_handles.len(), 2);

    let found = discover_handle.join().unwrap().unwrap();
    assert!(
        !found.is_empty(),
        "expected at least one UDP FleetHeartbeatPacket from OpenUwfService"
    );

    svc.stop();
    for h in loop_handles {
        h.join().unwrap();
    }
}
