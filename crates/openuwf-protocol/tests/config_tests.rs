//! Unit tests for configuration validation and TOML serialization (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::*;

#[test]
fn test_default_config_validity() {
    let config = OpenUwfConfig::default();
    assert!(config.validate().is_ok());

    assert_eq!(config.service.pipe_name, r"\\.\pipe\OpenUWF_IPC");
    assert_eq!(config.service.wmi_namespace, r"root\openuwf");
    assert_eq!(config.overlay.warning_threshold_percent, 80);
    assert_eq!(config.overlay.critical_reboot_threshold_percent, 92);
    assert_eq!(config.watchdog.poll_interval_ms, 2000);
    assert!(!config.mtls.enabled);
    assert_eq!(config.mtls.listen_port, 8443);
}

#[test]
fn test_mtls_config_validation() {
    let mut config = MtlsConfig::default();
    // Default disabled state is always valid
    assert!(config.validate().is_ok());

    // Enable mTLS with valid defaults
    config.enabled = true;
    assert!(config.validate().is_ok());

    // Invalid port 0
    config.listen_port = 0;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue("mTLS listen_port cannot be 0"))
    );
    config.listen_port = 8443;

    // Missing CA certificate path
    config.ca_certificate_path = String::new();
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "mTLS ca_certificate_path cannot be empty when mTLS is enabled"
        ))
    );
    config.ca_certificate_path = String::from(r"%ProgramData%\OpenUWF\certs\ca.crt");

    // Missing server certificate path
    config.server_certificate_path = String::new();
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "mTLS server_certificate_path cannot be empty when mTLS is enabled"
        ))
    );
    config.server_certificate_path = String::from(r"%ProgramData%\OpenUWF\certs\node.crt");

    // Missing server private key path
    config.server_private_key_path = String::new();
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "mTLS server_private_key_path cannot be empty when mTLS is enabled"
        ))
    );
}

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
fn test_overlay_threshold_validation() {
    let mut config = OverlayConfig::default();

    // Inverted thresholds: warning >= critical must fail
    config.warning_threshold_percent = 95;
    config.critical_reboot_threshold_percent = 90;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "warning_threshold must be strictly less than critical_reboot_threshold"
        ))
    );

    // Critical threshold > 98% must fail
    config.warning_threshold_percent = 80;
    config.critical_reboot_threshold_percent = 99;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "critical_reboot_threshold cannot exceed 98% to prevent BSOD"
        ))
    );

    // Tier 1 cache below 128 MB must fail
    config.critical_reboot_threshold_percent = 92;
    config.tier1_ram_cache_bytes = 64 * 1024 * 1024; // 64 MB
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "tier1_ram_cache_bytes must be at least 128 MB"
        ))
    );
}

#[test]
fn test_service_config_pipe_validation() {
    let mut config = ServiceConfig::default();

    // Invalid pipe name prefix
    config.pipe_name = String::from("invalid_pipe_name");
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "pipe_name must start with \\\\.\\pipe\\"
        ))
    );

    // Invalid WMI namespace prefix
    config.pipe_name = String::from(r"\\.\pipe\OpenUWF_IPC");
    config.wmi_namespace = String::from("invalid_wmi_namespace");
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "wmi_namespace must start with root\\"
        ))
    );
    config.wmi_namespace = String::from(r"root\openuwf");

    // Invalid client count (0)
    config.pipe_name = String::from(r"\\.\pipe\TestPipe");
    config.max_concurrent_ipc_clients = 0;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "max_concurrent_ipc_clients must be between 1 and 128"
        ))
    );
}

#[test]
fn test_watchdog_config_validation() {
    let mut config = WatchdogConfig::default();

    // Polling under 250ms must fail
    config.poll_interval_ms = 100;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "poll_interval_ms cannot be lower than 250ms to prevent CPU saturation"
        ))
    );

    // Critical reboot delay under 10s must fail
    config.poll_interval_ms = 1000;
    config.critical_reboot_delay_seconds = 5;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "critical_reboot_delay_seconds must be at least 10s"
        ))
    );
}

#[test]
fn test_toml_roundtrip_serialization() {
    let config = OpenUwfConfig::default();
    let toml_str = toml::to_string_pretty(&config).expect("TOML serialization must succeed");

    assert!(toml_str.contains("pipe_name"));
    assert!(toml_str.contains("warning_threshold_percent = 80"));

    let deserialized: OpenUwfConfig =
        toml::from_str(&toml_str).expect("TOML deserialization must succeed");

    assert_eq!(config, deserialized);
    assert!(deserialized.validate().is_ok());
}

#[test]
fn test_extended_config_validation_rules() {
    let mut cfg = OpenUwfConfig::default();
    cfg.service.log_level = String::from("verbose_invalid");
    assert!(cfg.validate().is_err());

    let mut cfg = OpenUwfConfig::default();
    cfg.service.profiles_dir = String::new();
    assert!(cfg.validate().is_err());

    let mut cfg = OpenUwfConfig::default();
    cfg.service.max_frame_size_bytes = 512;
    assert!(cfg.validate().is_err());

    let mut cfg = OpenUwfConfig::default();
    cfg.overlay.overlay_type = 99;
    assert!(cfg.validate().is_err());

    let mut cfg = OpenUwfConfig::default();
    cfg.auth.lockout_duration_seconds = 0;
    assert!(cfg.validate().is_err());

    let mut cfg = OpenUwfConfig::default();
    cfg.maintenance.scheduled_cron = String::from("   ");
    assert!(cfg.validate().is_err());
}

#[test]
fn test_fleet_transport_mode_psk_aead_validation() {
    use openuwf_protocol::config::{FleetTransportMode, MtlsConfig};

    let mut cfg = MtlsConfig::default();
    cfg.enabled = true;
    cfg.transport_mode = FleetTransportMode::PskAead;
    // PskAead must succeed even when X.509 cert paths are cleared
    cfg.ca_certificate_path.clear();
    cfg.server_certificate_path.clear();
    cfg.server_private_key_path.clear();
    assert!(cfg.validate().is_ok());

    // Empty psk_key_path must fail in PskAead mode
    cfg.psk_key_path = String::from("   ");
    assert!(cfg.validate().is_err());
}

#[test]
fn test_protection_mode_and_thaw_space_config_validation() {
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};

    let mut cfg = OpenUwfConfig::default();
    assert_eq!(cfg.protection_mode, ProtectionMode::Uwf);
    assert!(cfg.effective_exclusions_enabled());
    assert!(!cfg.thaw_space.enabled);
    assert_eq!(cfg.thaw_space.drive_letter, 'T');

    // Switch to DeepFreeze mode with valid ThawSpace
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    assert!(!cfg.effective_exclusions_enabled());
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 2048,
        auto_mount: true,
    };
    assert!(cfg.validate().is_ok());

    // TOML roundtrip preserves ProtectionMode and ThawSpaceConfig
    let toml_str = toml::to_string(&cfg).unwrap();
    let parsed: OpenUwfConfig = toml::from_str(&toml_str).unwrap();
    assert_eq!(parsed.protection_mode, ProtectionMode::DeepFreeze);
    assert_eq!(parsed.thaw_space, cfg.thaw_space);

    // Reject 'C' drive letter, lowercase drive letter, undersized VHDX, and empty path
    let mut bad = cfg.clone();
    bad.thaw_space.drive_letter = 'C';
    assert!(bad.validate().is_err());

    let mut bad_lower = cfg.clone();
    bad_lower.thaw_space.drive_letter = 't';
    assert!(bad_lower.validate().is_err());

    let mut bad_size = cfg.clone();
    bad_size.thaw_space.size_mb = 32;
    assert!(bad_size.validate().is_err());

    let mut bad_path = cfg.clone();
    bad_path.thaw_space.vhdx_path = String::from("   ");
    assert!(bad_path.validate().is_err());
}
