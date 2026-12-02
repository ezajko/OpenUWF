//! Process-Level Binary Tests for `openuwf-service`
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::process::Command;

use openuwf_protocol::OpenUwfConfig;
use openuwf_service::ConfigStore;

use crate::common::create_temp_test_dir;

#[test]
fn test_service_binary_help_and_version() {
    let help = Command::new(env!("CARGO_BIN_EXE_openuwf-service"))
        .arg("--help")
        .output()
        .expect("run openuwf-service --help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("Windows Service engine"));
    assert!(stdout.contains("--console"));
    assert!(stdout.contains("--mock"));
    assert!(stdout.contains("--config"));
    assert!(stdout.contains("--init-config"));

    let version = Command::new(env!("CARGO_BIN_EXE_openuwf-service"))
        .arg("--version")
        .output()
        .expect("run openuwf-service --version");
    assert!(version.status.success());
    let ver_stdout = String::from_utf8_lossy(&version.stdout);
    assert!(ver_stdout.starts_with("OpenUWFService "));
}

#[test]
fn test_service_binary_init_config_writes_valid_toml() {
    let dir = create_temp_test_dir("svc_bin_init_cfg");
    let cfg_path = dir.join("nested").join("config.toml");

    let out = Command::new(env!("CARGO_BIN_EXE_openuwf-service"))
        .args(["--init-config", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run openuwf-service --init-config");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Initialized configuration"));
    assert!(cfg_path.is_file());

    let loaded = ConfigStore::load_or_default(&cfg_path).unwrap();
    assert_eq!(loaded, OpenUwfConfig::default());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_service_binary_corrupt_and_invalid_config_fail_startup() {
    let dir = create_temp_test_dir("svc_bin_bad_cfg");

    // 1. Malformed TOML fails cleanly with exit code 1.
    let corrupt_path = dir.join("corrupt.toml");
    fs::write(&corrupt_path, "this is = [ broken toml").unwrap();
    let corrupt_out = Command::new(env!("CARGO_BIN_EXE_openuwf-service"))
        .args(["--mock", "--config"])
        .arg(&corrupt_path)
        .output()
        .expect("run openuwf-service with corrupt config");
    assert_eq!(corrupt_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&corrupt_out.stderr)
        .contains("Configuration load/validation failed"));

    // 2. Semantically invalid config (warning >= critical) fails cleanly with exit code 1.
    let invalid_path = dir.join("invalid.toml");
    let mut bad_cfg = OpenUwfConfig::default();
    bad_cfg.overlay.warning_threshold_percent = 95;
    bad_cfg.overlay.critical_reboot_threshold_percent = 90;
    fs::write(&invalid_path, toml::to_string_pretty(&bad_cfg).unwrap()).unwrap();
    let invalid_out = Command::new(env!("CARGO_BIN_EXE_openuwf-service"))
        .args(["--mock", "--config"])
        .arg(&invalid_path)
        .output()
        .expect("run openuwf-service with invalid threshold config");
    assert_eq!(invalid_out.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}
