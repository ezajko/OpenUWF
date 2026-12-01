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

fn assert_no_unknown_toml_keys(raw: &toml::Value, canonical: &toml::Value, path: &str) {
    match (raw, canonical) {
        (toml::Value::Table(raw_tbl), toml::Value::Table(can_tbl)) => {
            for (k, raw_v) in raw_tbl {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let can_v = can_tbl.get(k).unwrap_or_else(|| {
                    panic!("unknown TOML key ignored during deserialization: {child_path}")
                });
                assert_no_unknown_toml_keys(raw_v, can_v, &child_path);
            }
        }
        (toml::Value::Array(raw_arr), toml::Value::Array(can_arr)) => {
            for (idx, (rv, cv)) in raw_arr.iter().zip(can_arr.iter()).enumerate() {
                assert_no_unknown_toml_keys(rv, cv, &format!("{path}[{idx}]"));
            }
        }
        _ => {}
    }
}

fn check_config_toml_strict(name: &str, raw_str: &str) -> openuwf_protocol::config::OpenUwfConfig {
    let raw_val: toml::Value =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} invalid TOML syntax: {e}"));
    let cfg: openuwf_protocol::config::OpenUwfConfig =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} must parse: {e}"));
    cfg.validate()
        .unwrap_or_else(|e| panic!("{name} must validate: {e}"));
    let canonical = toml::Value::try_from(&cfg).expect("serialize OpenUwfConfig to toml::Value");
    assert_no_unknown_toml_keys(&raw_val, &canonical, name);
    cfg
}

fn check_profile_toml_strict(
    name: &str,
    raw_str: &str,
) -> openuwf_protocol::lockdown::LockdownProfile {
    let raw_val: toml::Value =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} invalid TOML syntax: {e}"));
    let prof: openuwf_protocol::lockdown::LockdownProfile =
        toml::from_str(raw_str).unwrap_or_else(|e| panic!("{name} must parse: {e}"));
    prof.validate()
        .unwrap_or_else(|e| panic!("{name} must validate: {e}"));
    let canonical = toml::Value::try_from(&prof).expect("serialize LockdownProfile to toml::Value");
    assert_no_unknown_toml_keys(&raw_val, &canonical, name);
    prof
}

#[test]
fn test_shipped_deploy_configs_and_profiles_validate_cleanly() {
    use openuwf_protocol::config::ProtectionMode;

    let cfg = check_config_toml_strict(
        "deploy/config.example.toml",
        include_str!("../../../deploy/config.example.toml"),
    );
    assert_eq!(cfg.protection_mode, ProtectionMode::Uwf);
    assert!(!cfg.auth.allow_elevated_admin_bypass);

    let df_cfg = check_config_toml_strict(
        "deploy/config.deepfreeze.example.toml",
        include_str!("../../../deploy/config.deepfreeze.example.toml"),
    );
    assert_eq!(df_cfg.protection_mode, ProtectionMode::DeepFreeze);
    assert!(df_cfg.thaw_space.enabled);
    assert!(!df_cfg.auth.allow_elevated_admin_bypass);

    check_profile_toml_strict(
        "deploy/profiles/academic-exam.toml",
        include_str!("../../../deploy/profiles/academic-exam.toml"),
    );
    check_profile_toml_strict(
        "deploy/profiles/public-kiosk.toml",
        include_str!("../../../deploy/profiles/public-kiosk.toml"),
    );
    let lab = check_profile_toml_strict(
        "deploy/profiles/default-lab.toml",
        include_str!("../../../deploy/profiles/default-lab.toml"),
    );
    assert!(lab.updates.block_windows_update);
    assert!(lab.network.block_doh_dot);
    assert!(!lab.network.blocked_hosts.is_empty());

    // Validate TOML examples embedded in docs/admin-guide.md
    let admin_guide = include_str!("../../../docs/admin-guide.md");
    let toml_blocks: Vec<&str> = admin_guide
        .split("```toml\n")
        .skip(1)
        .map(|s| s.split("```").next().expect("closing fence"))
        .collect();
    assert_eq!(toml_blocks.len(), 2);
    check_config_toml_strict("docs/admin-guide.md#OpenUwfConfig", toml_blocks[0]);
    check_profile_toml_strict("docs/admin-guide.md#LockdownProfile", toml_blocks[1]);
}

#[test]
fn test_psk_key_parsing_and_hostile_framing_rejections() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use openuwf_ctl::cli::Cli;
    use openuwf_ctl::executor::{execute_command, EXIT_GENERAL_ERROR};
    use openuwf_ctl::fleet::{parse_psk_key, send_signed_envelope_psk};
    use std::io::Write;

    // 1. parse_psk_key edge cases
    assert!(parse_psk_key(&[0x42u8; 32]).is_ok());
    let upper_hex_nl = format!("{}\n", "AB".repeat(32));
    assert_eq!(
        parse_psk_key(upper_hex_nl.as_bytes()).unwrap(),
        [0xABu8; 32]
    );
    assert!(parse_psk_key(&[0x42u8; 31]).is_err());
    assert!(parse_psk_key(&[0x42u8; 33]).is_err());
    assert!(parse_psk_key("ZZ".repeat(32).as_bytes()).is_err());

    let psk = [0x5Au8; 32];
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"secret",
        1000,
        1,
    );

    // 2. Hostile responses: oversized frame, truncated frame, tampered tag, reflected REQ AAD
    for case in 0..4u8 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            match case {
                0 => {
                    // Oversized > 1 MiB frame length
                    let _ = stream.write_all(&(2_000_000u32).to_le_bytes());
                }
                1 => {
                    // Truncated frame (claims 100 bytes, closes immediately)
                    let _ = stream.write_all(&(100u32).to_le_bytes());
                    let _ = stream.write_all(&[1u8; 10]);
                }
                2 => {
                    // Tampered ciphertext/tag
                    let _ = stream.write_all(&(40u32).to_le_bytes());
                    let _ = stream.write_all(&[0xFFu8; 40]);
                }
                _ => {
                    // Reflected REQ AAD instead of RES AAD (even with valid version byte)
                    let cipher = ChaCha20Poly1305::new((&psk).into());
                    let nonce = [7u8; 12];
                    let req_aad = openuwf_ctl::fleet::build_psk_aad(
                        b"OUWF-PSK-AEAD-V1-REQ",
                        1,
                        "ops-1",
                        1000,
                    );
                    let ct = cipher
                        .encrypt(
                            Nonce::from_slice(&nonce),
                            Payload {
                                msg: br#"{"accepted":true,"message":"ok","telemetry":null}"#,
                                aad: &req_aad,
                            },
                        )
                        .unwrap();
                    let _ = stream.write_all(&((1 + 12 + ct.len()) as u32).to_le_bytes());
                    let _ = stream.write_all(&[1u8]);
                    let _ = stream.write_all(&nonce);
                    let _ = stream.write_all(&ct);
                }
            }
        });
        assert!(
            send_signed_envelope_psk(&addr.to_string(), &env, &psk, 2).is_err(),
            "hostile PSK case {case} must fail"
        );
        srv.join().unwrap();
    }

    // 3. CLI mismatched --tls-cert without --tls-key rejected cleanly
    let tmp_ca = std::env::temp_dir().join(format!("openuwf_dummy_ca_{}.pem", std::process::id()));
    let tmp_cert =
        std::env::temp_dir().join(format!("openuwf_dummy_cert_{}.pem", std::process::id()));
    std::fs::write(&tmp_ca, b"dummy").unwrap();
    std::fs::write(&tmp_cert, b"dummy").unwrap();
    let cli_bad_tls = Cli::try_parse_from([
        "ouwfctl",
        "fleet",
        "send",
        "--target",
        "127.0.0.1:8443",
        "--secret",
        "fleet-secret",
        "--action",
        "query",
        "--tls-ca",
        tmp_ca.to_str().unwrap(),
        "--tls-cert",
        tmp_cert.to_str().unwrap(),
    ])
    .unwrap();
    let mut mock = MockIpcTransport::new(vec![]);
    assert_eq!(
        execute_command(&cli_bad_tls, &mut mock).exit_code,
        EXIT_GENERAL_ERROR
    );
    let _ = std::fs::remove_file(&tmp_ca);
    let _ = std::fs::remove_file(&tmp_cert);
}

#[test]
fn test_rfc4231_hmac_sha256_vectors_empty_secret_and_psk_random_nonces() {
    use openuwf_ctl::fleet::{hmac_sha256, send_signed_envelope_psk, try_build_and_sign_envelope};
    use std::io::Read;

    // RFC 4231 Test Case 1
    let key1 = [0x0Bu8; 20];
    let msg1 = b"Hi There";
    let expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    let mac1: String = hmac_sha256(&key1, msg1)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(mac1, expected1);

    // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
    let key2 = b"Jefe";
    let msg2 = b"what do ya want for nothing?";
    let expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    let mac2: String = hmac_sha256(key2, msg2)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(mac2, expected2);

    // Fail-closed empty secret rejection
    assert!(
        try_build_and_sign_envelope(RemoteFleetCommand::QueryTelemetry, "ops-1", b"", 1000, 1,)
            .is_err()
    );

    // Capture PskAead request wire nonces across consecutive sends to ensure 96-bit CSPRNG uniqueness
    let psk = [0x33u8; 32];
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"signing-secret",
        1234,
        99,
    );
    let mut observed_nonces = Vec::new();
    for _ in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let total_len = u32::from_le_bytes(len_buf) as usize;
            let mut frame = vec![0u8; total_len];
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(frame[0], 1); // version = 1
            let key_id_len = u16::from_le_bytes([frame[9], frame[10]]) as usize;
            let nonce_start = 11 + key_id_len;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&frame[nonce_start..nonce_start + 12]);
            nonce
        });
        let _ = send_signed_envelope_psk(&addr.to_string(), &env, &psk, 1);
        observed_nonces.push(srv.join().unwrap());
    }
    for i in 0..observed_nonces.len() {
        for j in (i + 1)..observed_nonces.len() {
            assert_ne!(
                observed_nonces[i], observed_nonces[j],
                "PskAead CSPRNG nonces must never repeat"
            );
        }
    }
}

#[test]
fn test_send_signed_envelope_rejects_oversized_response_line() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut stream, &mut req_buf);
        // Flood > 1 MiB without newline
        let chunk = vec![b'A'; 64 * 1024];
        for _ in 0..18 {
            if stream.write_all(&chunk).is_err() {
                break;
            }
        }
    });

    let signed = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"fleet-secret",
        1000,
        42,
    );
    let res = send_signed_envelope(&addr.to_string(), &signed, 2);
    assert!(res.is_err());
    srv.join().unwrap();
}

#[test]
fn test_a12_powershell_and_inf_deployment_invariants() {
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");

    let psm1 = std::fs::read_to_string(root.join("scripts/powershell/OpenUWF/OpenUWF.psm1"))
        .expect("read OpenUWF.psm1");
    assert!(
        !psm1.contains("$args =") && !psm1.contains("$args +="),
        "OpenUWF.psm1 must not shadow automatic $args variable"
    );
    assert!(psm1.contains("-join [Environment]::NewLine"));
    assert!(psm1.contains("PSObject.Properties"));

    let install_ps1 = std::fs::read_to_string(root.join("scripts/powershell/Install-OpenUwf.ps1"))
        .expect("read Install-OpenUwf.ps1");
    assert!(install_ps1.contains("$PSScriptRoot"));
    assert!(!install_ps1.contains(r".\deploy\"));
    assert!(!install_ps1.contains(r".\mof\"));
    assert!(install_ps1.contains("*S-1-5-18"));
    assert!(install_ps1.contains("*S-1-5-32-544"));
    assert!(install_ps1.contains("/inheritance:r"));

    let testlab_ps1 = std::fs::read_to_string(root.join("scripts/powershell/Enable-TestLab.ps1"))
        .expect("read Enable-TestLab.ps1");
    assert!(testlab_ps1.contains("$LASTEXITCODE"));

    let inf = std::fs::read_to_string(root.join("deploy/openuwf.inf")).expect("read openuwf.inf");
    assert!(inf.contains("{71A27CDD-812A-11CF-BEC7-08002BE2092F}"));
    assert!(inf.contains("UpperFilters"));
    assert!(inf.contains("370050"));
}
