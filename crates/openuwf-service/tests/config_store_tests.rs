//! ConfigStore & ProfileRepository Persistence Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::path::PathBuf;

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::OpenUwfConfig;
use openuwf_service::{ConfigStore, ProfileRepository};

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("openuwf_cfg_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_config_store_resolve_priority() {
    let cli_path = PathBuf::from("/custom/cli/config.toml");
    assert_eq!(ConfigStore::resolve_path(Some(&cli_path)), cli_path);

    let default_resolved = ConfigStore::resolve_path(None);
    assert!(default_resolved.to_string_lossy().contains("config.toml"));
}

#[test]
fn test_config_store_missing_file_returns_default() {
    let dir = temp_test_dir("missing");
    let path = dir.join("nonexistent.toml");

    let cfg = ConfigStore::load_or_default(&path).unwrap();
    assert_eq!(cfg, OpenUwfConfig::default());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_config_store_atomic_save_and_reload() {
    let dir = temp_test_dir("save_reload");
    let path = dir.join("nested").join("config.toml");

    let mut cfg = OpenUwfConfig::default();
    cfg.overlay.warning_threshold_percent = 75;
    cfg.service.log_level = String::from("debug");

    ConfigStore::save_atomic(&path, &cfg).unwrap();
    assert!(path.exists());
    assert!(!path.with_extension("toml.tmp").exists());

    let loaded = ConfigStore::load_or_default(&path).unwrap();
    assert_eq!(loaded, cfg);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_config_store_rejects_corrupt_toml_and_invalid_values() {
    let dir = temp_test_dir("corrupt");
    let corrupt_path = dir.join("corrupt.toml");
    fs::write(&corrupt_path, "this is not valid = [ toml").unwrap();
    assert!(ConfigStore::load_or_default(&corrupt_path).is_err());

    let invalid_path = dir.join("invalid.toml");
    let mut bad_cfg = OpenUwfConfig::default();
    bad_cfg.overlay.warning_threshold_percent = 95;
    bad_cfg.overlay.critical_reboot_threshold_percent = 90;
    let raw = toml::to_string_pretty(&bad_cfg).unwrap();
    fs::write(&invalid_path, raw).unwrap();
    assert!(ConfigStore::load_or_default(&invalid_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_profile_repository_list_and_load() {
    let dir = temp_test_dir("profiles");
    let mut profile = LockdownProfile::default();
    profile.name = String::from("lab-kiosk");
    profile.description = String::from("Public Library Kiosk");

    let raw = toml::to_string_pretty(&profile).unwrap();
    fs::write(dir.join("lab-kiosk.toml"), raw).unwrap();
    fs::write(dir.join("ignore.txt"), "not a profile").unwrap();

    let dir_str = dir.to_string_lossy().to_string();
    let listed = ProfileRepository::list_profiles(&dir_str).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, "lab-kiosk");
    assert_eq!(listed[0].1, "Public Library Kiosk");

    let loaded = ProfileRepository::load_profile(&dir_str, "lab-kiosk").unwrap();
    assert_eq!(loaded.name, "lab-kiosk");

    let _ = fs::remove_dir_all(&dir);
}
