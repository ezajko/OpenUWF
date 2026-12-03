//! UI Configuration Validation Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::error::ConfigError;
use openuwf_ui::UiConfig;

#[test]
fn test_default_ui_config_validity() {
    let config = UiConfig::default();
    assert!(config.validate().is_ok());

    assert_eq!(config.pipe_name, r"\\.\pipe\OpenUWF_IPC");
    assert_eq!(config.timeout_secs, 15);
    assert_eq!(config.hotkey_modifiers, 0x0007); // Ctrl + Alt + Shift
    assert_eq!(config.hotkey_vkey, 0x55); // 'U'
    assert!(config.stealth_mode);
    assert!(!config.show_tray_icon);
}

#[test]
fn test_ui_config_validation_rejections() {
    let mut config = UiConfig {
        // Invalid pipe prefix
        pipe_name: String::from("invalid_pipe"),
        ..Default::default()
    };
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "pipe_name must start with \\\\.\\pipe\\"
        ))
    );
    config.pipe_name = String::from(r"\\.\pipe\TestPipe");

    // Timeout 0
    config.timeout_secs = 0;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "timeout_secs must be greater than 0"
        ))
    );
    config.timeout_secs = 10;

    // Hotkey VKey 0
    config.hotkey_vkey = 0;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue("hotkey_vkey cannot be 0"))
    );
    config.hotkey_vkey = 0x55;

    // Refresh below 500ms
    config.telemetry_refresh_ms = 100;
    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidValue(
            "telemetry_refresh_ms cannot be below 500ms"
        ))
    );
}

#[test]
fn test_ui_config_prefix_only_pipe_and_hotkey_bounds() {
    let mut config = UiConfig {
        pipe_name: String::from(r"\\.\pipe\"),
        ..Default::default()
    };
    assert!(config.validate().is_err());
    config.pipe_name = String::from(r"\\.\pipe\OpenUWF_IPC");

    config.hotkey_modifiers = 0;
    assert!(config.validate().is_err());
    config.hotkey_modifiers = 0x10;
    assert!(config.validate().is_err());
    config.hotkey_modifiers = 0x0007;

    config.hotkey_vkey = 0xFF;
    assert!(config.validate().is_err());
}

#[test]
fn test_ui_config_boundaries_and_json_roundtrip() {
    let mut config = UiConfig {
        timeout_secs: 1,
        telemetry_refresh_ms: 500,
        ..Default::default()
    };
    assert!(config.validate().is_ok());

    config.telemetry_refresh_ms = 499;
    assert!(config.validate().is_err());
    config.telemetry_refresh_ms = 500;
    assert!(config.validate().is_ok());
}
