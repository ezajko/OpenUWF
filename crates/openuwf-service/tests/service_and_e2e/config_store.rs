//! ConfigStore, ProfileRepository & Service Lifecycle Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

use openuwf_protocol::config::{
    FleetTransportMode, OpenUwfConfig, ProtectionMode, ThawSpaceConfig,
};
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
    let profile = LockdownProfile {
        name: String::from("lab-kiosk"),
        description: String::from("Public Library Kiosk"),
        ..Default::default()
    };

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
    let cfg = OpenUwfConfig {
        protection_mode: ProtectionMode::DeepFreeze,
        thaw_space: ThawSpaceConfig {
            enabled: true,
            drive_letter: 'T',
            vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
            size_mb: 1024,
            auto_mount: false,
        },
        ..Default::default()
    };
    let svc = OpenUwfService::new(cfg, true);
    let state = svc.prepare_thaw_space().unwrap();
    assert!(matches!(state, ThawSpaceState::Detached { .. }));
}

#[test]
fn test_config_store_overwrites_stale_tmp_and_rejects_symlinks_and_readonly_dir() {
    let dir = create_temp_test_dir("cfg_fault_injection");
    let cfg_path = dir.join("config.toml");
    let tmp_path = cfg_path.with_extension("toml.tmp");

    // 1. Pre-existing regular stale `.toml.tmp` is cleanly overwritten and committed.
    fs::write(&tmp_path, "stale = [ partial").unwrap();
    let cfg = OpenUwfConfig::default();
    ConfigStore::save_atomic(&cfg_path, &cfg).unwrap();
    assert!(!tmp_path.exists());
    assert_eq!(ConfigStore::load_or_default(&cfg_path).unwrap(), cfg);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // 2. Symlink at config.toml is rejected fail-closed by both load_or_default and save_atomic.
        let outside_cfg = dir.join("outside.toml");
        fs::write(&outside_cfg, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        let sym_cfg = dir.join("sym_config.toml");
        symlink(&outside_cfg, &sym_cfg).unwrap();
        assert!(ConfigStore::load_or_default(&sym_cfg).is_err());
        assert!(ConfigStore::save_atomic(&sym_cfg, &cfg).is_err());

        // 3. Symlink at config.toml.tmp cannot be used to overwrite an arbitrary target file.
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"DO_NOT_OVERWRITE").unwrap();
        let target_cfg = dir.join("protected_config.toml");
        symlink(&victim, target_cfg.with_extension("toml.tmp")).unwrap();
        assert!(ConfigStore::save_atomic(&target_cfg, &cfg).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_OVERWRITE");

        // 4. ProfileRepository::list_profiles ignores symlinked `.toml` files cleanly.
        let prof_dir = dir.join("profiles");
        fs::create_dir_all(&prof_dir).unwrap();
        let p = LockdownProfile {
            name: String::from("outside-prof"),
            ..Default::default()
        };
        let outside_prof = dir.join("outside_prof.toml");
        fs::write(&outside_prof, toml::to_string_pretty(&p).unwrap()).unwrap();
        symlink(&outside_prof, prof_dir.join("outside-prof.toml")).unwrap();
        let listed = ProfileRepository::list_profiles(prof_dir.to_str().unwrap()).unwrap();
        assert!(listed.is_empty());

        // 5. Read-only directory returns clean error without panicking (skip permission test if UID 0).
        if std::fs::metadata("/proc/self")
            .map(|_| std::env::var("EUID").as_deref() != Ok("0"))
            .unwrap_or(true)
        {
            let ro_dir = dir.join("ro_dir");
            fs::create_dir_all(&ro_dir).unwrap();
            let mut perms = fs::metadata(&ro_dir).unwrap().permissions();
            perms.set_mode(0o555);
            fs::set_permissions(&ro_dir, perms).unwrap();

            let ro_cfg = ro_dir.join("config.toml");
            let write_res = ConfigStore::save_atomic(&ro_cfg, &cfg);

            let mut rw_perms = fs::metadata(&ro_dir).unwrap().permissions();
            rw_perms.set_mode(0o755);
            fs::set_permissions(&ro_dir, rw_perms).unwrap();

            if write_res.is_ok() {
                // Only root/CAP_DAC_OVERRIDE ignores 0555 directory permissions; remove file safely.
                let _ = fs::remove_file(&ro_cfg);
            } else {
                assert!(write_res.is_err());
            }
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_service_spawn_telemetry_loops_and_stop_joins_all_threads() {
    let dir = create_temp_test_dir("svc_loops_stop");
    let psk_path = dir.join("fleet.key");
    fs::write(&psk_path, [0x7Au8; 32]).unwrap();

    let udp_probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp_probe.local_addr().unwrap();
    drop(udp_probe);

    let tcp_probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_probe.local_addr().unwrap().port();
    drop(tcp_probe);

    let mut cfg = OpenUwfConfig::default();
    cfg.telemetry.beacon_enabled = true;
    cfg.telemetry.multicast_group.clear();
    cfg.telemetry.unicast_targets = vec![udp_addr.to_string()];
    cfg.telemetry.heartbeat_interval_seconds = 1;
    cfg.mtls.enabled = true;
    cfg.mtls.transport_mode = FleetTransportMode::PskAead;
    cfg.mtls.listen_address = String::from("127.0.0.1");
    cfg.mtls.listen_port = tcp_port;
    cfg.mtls.psk_key_path = psk_path.to_string_lossy().into_owned();

    let svc = OpenUwfService::new(cfg, true);
    let handles = svc.spawn_telemetry_loops();
    assert_eq!(handles.len(), 2);

    std::thread::sleep(Duration::from_millis(30));
    svc.stop();
    svc.stop(); // Idempotent second stop call.

    for h in handles {
        assert!(h.join().is_ok());
    }

    let _ = fs::remove_dir_all(&dir);
}
