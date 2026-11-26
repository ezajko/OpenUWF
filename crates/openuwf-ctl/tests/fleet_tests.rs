//! Fleet Discovery, Envelope Signing, and Remote Transport Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, UdpSocket};
use std::thread;
use std::time::Duration;

use clap::Parser;
use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::{execute_command, EXIT_INVALID_ARGUMENT, EXIT_SUCCESS};
use openuwf_ctl::fleet::{build_and_sign_envelope, discover_beacons, send_signed_envelope};
use openuwf_ctl::output::CliOutput;
use openuwf_ctl::transport::MockIpcTransport;
use openuwf_protocol::{
    FleetHeartbeatPacket, RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope,
    FLEET_TELEMETRY_SCHEMA_VERSION,
};

#[test]
fn test_fleet_discover_loopback_udp_deduplication() {
    let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target_addr = server_sock.local_addr().unwrap();

    // Send two packets for HOST-A (older and newer) and one for HOST-B
    let p1 = FleetHeartbeatPacket {
        schema_version: FLEET_TELEMETRY_SCHEMA_VERSION,
        hostname: String::from("HOST-A"),
        ip_address: String::from("10.0.0.10"),
        mac_address: String::from("00:11:22:33:44:01"),
        filter_state: String::from("FROZEN"),
        thaw_reboots_remaining: 0,
        tier1_ram_pct: 12.5,
        tier2_disk_pct: 1.0,
        lockdown_state: String::from("UNLOCKED"),
        active_profile: None,
        timestamp_utc: 100,
        uptime_seconds: 50,
    };
    let mut p1_newer = p1.clone();
    p1_newer.timestamp_utc = 200;
    p1_newer.tier1_ram_pct = 15.0;

    let mut p2 = p1.clone();
    p2.hostname = String::from("HOST-B");
    p2.lockdown_state = String::from("LOCKED");
    p2.active_profile = Some(String::from("academic-exam"));

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let bind_str = target_addr.to_string();
    drop(server_sock);

    let handle = thread::spawn(move || discover_beacons(&bind_str, None, 400, 10));

    thread::sleep(Duration::from_millis(50));
    sender
        .send_to(&serde_json::to_vec(&p1).unwrap(), target_addr)
        .unwrap();
    sender
        .send_to(&serde_json::to_vec(&p1_newer).unwrap(), target_addr)
        .unwrap();
    sender
        .send_to(&serde_json::to_vec(&p2).unwrap(), target_addr)
        .unwrap();

    let found = handle.join().unwrap().unwrap();
    assert_eq!(found.len(), 2);
    let host_a = found.iter().find(|p| p.hostname == "HOST-A").unwrap();
    assert_eq!(host_a.timestamp_utc, 200);
    assert_eq!(host_a.tier1_ram_pct, 15.0);
}

#[test]
fn test_fleet_send_dry_run_and_loopback_tcp_dispatch() {
    // Missing target without --dry-run -> EXIT_INVALID_ARGUMENT
    let cli_missing = Cli::try_parse_from([
        "ouwfctl", "fleet", "send", "--secret", "k", "--action", "query",
    ])
    .unwrap();
    let mut mock = MockIpcTransport::new(vec![]);
    assert_eq!(
        execute_command(&cli_missing, &mut mock).exit_code,
        EXIT_INVALID_ARGUMENT
    );

    // --dry-run outputs signed JSON envelope
    let cli_dry = Cli::try_parse_from([
        "ouwfctl",
        "--json",
        "fleet",
        "send",
        "--secret",
        "fleet-secret",
        "--key-id",
        "ops-1",
        "--action",
        "protect",
        "--immediate",
        "--dry-run",
    ])
    .unwrap();
    let res = execute_command(&cli_dry, &mut mock);
    assert_eq!(res.exit_code, EXIT_SUCCESS);
    let parsed: CliOutput<SignedCommandEnvelope> = serde_json::from_str(&res.message).unwrap();
    let env = parsed.data.unwrap();
    assert_eq!(env.signer_key_id, "ops-1");
    assert_eq!(env.signature_hex.len(), 64);

    // Live loopback TCP roundtrip
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let rx: SignedCommandEnvelope = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(rx.signer_key_id, "ops-1");

        let reply = RemoteCommandResult {
            accepted: true,
            message: String::from("Applied"),
            telemetry: None,
        };
        let mut out = serde_json::to_vec(&reply).unwrap();
        out.push(b'\n');
        let mut writer = stream;
        writer.write_all(&out).unwrap();
    });

    let signed = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"fleet-secret",
        1000,
        42,
    );
    let reply = send_signed_envelope(&addr.to_string(), &signed, 5).unwrap();
    assert!(reply.accepted);
    assert_eq!(reply.message, "Applied");
    server_thread.join().unwrap();
}

#[test]
fn test_shipped_deploy_configs_and_profiles_validate_cleanly() {
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode};
    use openuwf_protocol::lockdown::LockdownProfile;

    let cfg_raw = include_str!("../../../deploy/config.example.toml");
    let cfg: OpenUwfConfig = toml::from_str(cfg_raw).expect("config.example.toml must parse");
    cfg.validate().expect("config.example.toml must validate");
    assert_eq!(cfg.protection_mode, ProtectionMode::Uwf);
    assert!(!cfg.auth.allow_elevated_admin_bypass);

    let df_raw = include_str!("../../../deploy/config.deepfreeze.example.toml");
    let df_cfg: OpenUwfConfig =
        toml::from_str(df_raw).expect("config.deepfreeze.example.toml must parse");
    df_cfg
        .validate()
        .expect("config.deepfreeze.example.toml must validate");
    assert_eq!(df_cfg.protection_mode, ProtectionMode::DeepFreeze);
    assert!(df_cfg.thaw_space.enabled);
    assert!(!df_cfg.auth.allow_elevated_admin_bypass);

    let exam_raw = include_str!("../../../deploy/profiles/academic-exam.toml");
    let exam: LockdownProfile = toml::from_str(exam_raw).expect("academic-exam.toml must parse");
    exam.validate().expect("academic-exam.toml must validate");

    let kiosk_raw = include_str!("../../../deploy/profiles/public-kiosk.toml");
    let kiosk: LockdownProfile = toml::from_str(kiosk_raw).expect("public-kiosk.toml must parse");
    kiosk.validate().expect("public-kiosk.toml must validate");

    let lab_raw = include_str!("../../../deploy/profiles/default-lab.toml");
    let lab: LockdownProfile = toml::from_str(lab_raw).expect("default-lab.toml must parse");
    lab.validate().expect("default-lab.toml must validate");
    assert!(lab.updates.block_windows_update);
    assert!(lab.network.block_doh_dot);
    assert!(!lab.network.blocked_hosts.is_empty());
}
