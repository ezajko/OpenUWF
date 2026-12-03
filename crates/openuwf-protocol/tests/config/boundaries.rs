//! System Path Expansion & Configuration Boundary Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::config::*;
use openuwf_protocol::PassphraseVerifier;

#[test]
fn test_expand_system_path() {
    let template = r"%SystemDrive%\openuwf_swap.bin";
    let expanded = expand_system_path(template);
    assert!(!expanded.contains("%SystemDrive%"));
    assert!(expanded.ends_with(r"\openuwf_swap.bin"));

    let cert_template = r"%ProgramData%\OpenUWF\certs\ca.crt";
    let expanded_cert = expand_system_path(cert_template);
    assert!(!expanded_cert.contains("%ProgramData%"));
    assert!(expanded_cert.ends_with(r"\OpenUWF\certs\ca.crt"));

    let script_template = r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe";
    let expanded_script = expand_system_path(script_template);
    assert!(!expanded_script.contains("%SystemRoot%"));
    assert!(expanded_script.ends_with(r"\System32\WindowsPowerShell\v1.0\powershell.exe"));
}

#[test]
fn test_expand_system_path_edge_cases() {
    assert_eq!(expand_system_path(""), "");
    assert_eq!(
        expand_system_path(r"D:\Static\Path\file.bin"),
        r"D:\Static\Path\file.bin"
    );
    let expanded = expand_system_path(r"%SystemDrive%\OpenUWF\%ProgramData%");
    assert!(!expanded.contains("%SystemDrive%"));

    // Case-insensitive expansion without touching unknown variables
    let mixed = expand_system_path(r"%systemdrive%\openuwf\%SYSTEMROOT%\%UNKNOWN%");
    assert!(!mixed.contains("%systemdrive%"));
    assert!(!mixed.contains("%SYSTEMROOT%"));
    assert!(mixed.contains("%UNKNOWN%"));
}

#[test]
fn test_service_and_overlay_hardening_boundaries() {
    let svc = ServiceConfig {
        pipe_name: String::from(r"\\.\pipe\"),
        ..Default::default()
    };
    assert!(svc.validate().is_err());

    let mut svc2 = ServiceConfig::default();
    svc2.telemetry_pipe_name = svc2.pipe_name.clone();
    assert!(svc2.validate().is_err());

    let ov = OverlayConfig {
        tier2_swap_file_bytes: 0,
        ..Default::default()
    };
    assert!(ov.validate().is_err());
}

#[test]
fn test_auth_maintenance_watchdog_and_telemetry_boundaries() {
    let mut auth = AuthConfig::default();
    assert!(auth.validate().is_ok());
    auth.session_ttl_seconds = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.max_failed_attempts = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.challenge_ttl_seconds = 0;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.pbkdf2_iterations = 9_999;
    assert!(auth.validate().is_err());
    auth = AuthConfig::default();
    auth.passphrase_hash = Some(String::from("unsalted-sha256-deadbeef"));
    assert!(auth.validate().is_err());
    let valid_verifier =
        PassphraseVerifier::from_passphrase("test-passphrase", [0x42; 16], 10_000).unwrap();
    auth.passphrase_hash = Some(valid_verifier.encode());
    assert!(auth.validate().is_ok());

    let mut maint = MaintenanceConfig {
        execution_timeout_seconds: 59,
        ..Default::default()
    };
    assert!(maint.validate().is_err());
    maint = MaintenanceConfig::default();
    maint.script_runner_path.clear();
    assert!(maint.validate().is_err());

    let mut lc = LockdownConfig {
        auto_apply_on_boot: true,
        default_profile: String::from("   "),
    };
    assert!(lc.validate().is_err());
    lc.default_profile = String::from("default-lab");
    assert!(lc.validate().is_ok());

    let mut wd = WatchdogConfig {
        poll_interval_ms: 249,
        ..Default::default()
    };
    assert!(wd.validate().is_err());
    wd.poll_interval_ms = 250;
    wd.critical_reboot_delay_seconds = 9;
    assert!(wd.validate().is_err());
    wd.critical_reboot_delay_seconds = 10;
    assert!(wd.validate().is_ok());

    let mtls = MtlsConfig {
        enabled: true,
        listen_address: String::from("   "),
        ..Default::default()
    };
    assert!(mtls.validate().is_err());

    let mut tel = TelemetryConfig {
        beacon_enabled: true,
        ..Default::default()
    };
    tel.multicast_group.clear();
    tel.unicast_targets.push(String::from("10.0.0.5:9000"));
    assert!(tel.validate().is_ok());
}
