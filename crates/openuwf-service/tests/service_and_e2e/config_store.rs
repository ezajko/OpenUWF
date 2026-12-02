//! ConfigStore, ProfileRepository & Service Lifecycle Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::path::PathBuf;

use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};
use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_service::{ConfigStore, OpenUwfService, ProfileRepository, ThawSpaceState};

use crate::common::create_temp_test_dir;

#[test]
fn test_config_store_resolve_priority() {
    let cli_path = PathBuf::from("/custom/cli/config.toml");
    assert_eq!(ConfigStore::resolve_path(Some(&cli_path)), cli_path);

    let default_resolved = ConfigStore::resolve_path(None);
    assert!(default_resolved.to_string_lossy().contains("config.toml"));
}

#[test]
fn test_config_store_env_var_fallback() {
    let old = std::env::var("OUWF_CONFIG_PATH").ok();
    std::env::set_var("OUWF_CONFIG_PATH", "   ");
    let resolved = ConfigStore::resolve_path(None);
    assert!(resolved.to_string_lossy().contains("config.toml"));

    if let Some(prev) = old {
        std::env::set_var("OUWF_CONFIG_PATH", prev);
    } else {
        std::env::remove_var("OUWF_CONFIG_PATH");
    }
}

#[test]
fn test_config_store_missing_file_returns_default() {
    let dir = create_temp_test_dir("cfg_missing");
    let path = dir.join("nonexistent.toml");

    let cfg = ConfigStore::load_or_default(&path).unwrap();
    assert_eq!(cfg, OpenUwfConfig::default());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_config_store_atomic_save_and_reload() {
    let dir = create_temp_test_dir("cfg_save_reload");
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
    let dir = create_temp_test_dir("cfg_corrupt");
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
    let dir = create_temp_test_dir("cfg_profiles");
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

#[test]
fn test_profile_repository_rejects_path_traversal_and_symlinks() {
    let temp_dir = create_temp_test_dir("profile_traversal");
    let valid_prof = LockdownProfile::default();
    let prof_toml = toml::to_string_pretty(&valid_prof).unwrap();
    let valid_path = temp_dir.join("valid-exam.toml");
    fs::write(&valid_path, &prof_toml).unwrap();

    let outside_path = temp_dir.with_file_name(format!("outside_{}.toml", std::process::id()));
    fs::write(&outside_path, &prof_toml).unwrap();

    let dir_str = temp_dir.to_string_lossy().to_string();
    assert!(ProfileRepository::load_profile(&dir_str, "valid-exam").is_ok());
    assert!(ProfileRepository::load_profile(&dir_str, outside_path.to_str().unwrap()).is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "../escape").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "sub/valid-exam").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, r"..\escape").is_err());
    assert!(ProfileRepository::load_profile(&dir_str, "C:escape").is_err());

    #[cfg(unix)]
    {
        let sym_profile = temp_dir.join("symlinked.toml");
        std::os::unix::fs::symlink(&outside_path, &sym_profile).unwrap();
        assert!(ProfileRepository::load_profile(&dir_str, "symlinked").is_err());
    }

    let _ = fs::remove_file(&outside_path);
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_service_lifecycle_stop_and_thaw_space_auto_mount_false() {
    let svc_idle = OpenUwfService::new(OpenUwfConfig::default(), true);
    svc_idle.stop();

    // prepare_thaw_space with auto_mount == false provisions VHDX without attaching
    let mut cfg = OpenUwfConfig::default();
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 1024,
        auto_mount: false,
    };
    let svc = OpenUwfService::new(cfg, true);
    let state = svc.prepare_thaw_space().unwrap();
    assert!(matches!(state, ThawSpaceState::Detached { .. }));
}
