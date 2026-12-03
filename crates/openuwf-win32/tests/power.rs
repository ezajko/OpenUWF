//! Host & Windows-Native Contract Tests for `openuwf-win32` Power & Execution State FFI Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_protocol::{ConfigError, OuwfError};
use openuwf_win32::{
    encode_utf16_null_terminated, initiate_system_shutdown, map_win32_error_to_ntstatus,
    set_thread_execution_state, ShutdownConfig, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
    ES_AWAYMODE_REQUIRED, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, ES_USER_PRESENT,
    MAX_SHUTDOWN_MESSAGE_CHARS, MAX_SHUTDOWN_TIMEOUT_SECS,
    SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE, STATUS_NOT_SUPPORTED,
};

#[test]
fn test_win32_execution_state_constants_match_sdk_bitmasks() {
    assert_eq!(ES_SYSTEM_REQUIRED, 0x0000_0001);
    assert_eq!(ES_DISPLAY_REQUIRED, 0x0000_0002);
    assert_eq!(ES_USER_PRESENT, 0x0000_0004);
    assert_eq!(ES_AWAYMODE_REQUIRED, 0x0000_0040);
    assert_eq!(ES_CONTINUOUS, 0x8000_0000);

    // Every individual flag occupies a distinct non-overlapping bit.
    let flags = [
        ES_SYSTEM_REQUIRED,
        ES_DISPLAY_REQUIRED,
        ES_USER_PRESENT,
        ES_AWAYMODE_REQUIRED,
        ES_CONTINUOUS,
    ];
    let combined = flags.iter().copied().fold(0u32, |acc, f| acc | f);
    assert_eq!(combined.count_ones() as usize, flags.len());
}

#[test]
fn test_encode_utf16_null_terminated_contract() {
    let encoded = encode_utf16_null_terminated("OpenUWF Šč").unwrap();
    assert_eq!(encoded.last().copied(), Some(0));
    let decoded = String::from_utf16(&encoded[..encoded.len() - 1]).unwrap();
    assert_eq!(decoded, "OpenUWF Šč");

    let nul_err = encode_utf16_null_terminated("bad\0string").unwrap_err();
    assert!(matches!(
        nul_err,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));
}

#[test]
fn test_win32_error_to_ntstatus_mapping() {
    assert_eq!(map_win32_error_to_ntstatus(2), 0xC000_0034);
    assert_eq!(map_win32_error_to_ntstatus(3), 0xC000_0034);
    assert_eq!(map_win32_error_to_ntstatus(5), 0xC000_0022);
    assert_eq!(map_win32_error_to_ntstatus(50), STATUS_NOT_SUPPORTED);
    assert_eq!(map_win32_error_to_ntstatus(87), 0xC000_000D);
    assert_eq!(map_win32_error_to_ntstatus(122), 0xC000_0023);
    assert_eq!(map_win32_error_to_ntstatus(234), 0xC000_0023);
    assert_eq!(map_win32_error_to_ntstatus(1300), 0xC000_0061);
    assert_eq!(map_win32_error_to_ntstatus(1314), 0xC000_0061);
    assert_eq!(map_win32_error_to_ntstatus(999), 0xC007_03E7);
}

#[test]
fn test_shutdown_config_defaults_and_validation() {
    let cfg = ShutdownConfig::default();
    assert_eq!(cfg.timeout_secs, DEFAULT_SHUTDOWN_TIMEOUT_SECS);
    assert!(cfg.force_close_apps);
    assert!(cfg.reboot_after_shutdown);
    assert_eq!(
        cfg.reason_flags,
        SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE
    );
    assert!(cfg.validate().is_ok());

    let empty_msg = ShutdownConfig {
        message: String::from("   "),
        ..ShutdownConfig::default()
    };
    assert!(empty_msg.validate().is_err());

    let nul_msg = ShutdownConfig {
        message: String::from("reboot\0now"),
        ..ShutdownConfig::default()
    };
    assert!(nul_msg.validate().is_err());

    let long_msg = ShutdownConfig {
        message: "x".repeat(MAX_SHUTDOWN_MESSAGE_CHARS + 1),
        ..ShutdownConfig::default()
    };
    assert!(long_msg.validate().is_err());

    let huge_timeout = ShutdownConfig {
        timeout_secs: MAX_SHUTDOWN_TIMEOUT_SECS + 1,
        ..ShutdownConfig::default()
    };
    assert!(huge_timeout.validate().is_err());
}

#[test]
fn test_initiate_system_shutdown_rejects_invalid_config_before_syscall() {
    let invalid = ShutdownConfig {
        message: String::new(),
        ..ShutdownConfig::default()
    };
    let err = initiate_system_shutdown(&invalid).unwrap_err();
    assert!(matches!(
        err,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_initiate_system_shutdown_non_windows_returns_not_supported() {
    let err = initiate_system_shutdown(&ShutdownConfig::default()).unwrap_err();
    assert_eq!(
        err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[cfg(not(windows))]
#[test]
fn test_set_thread_execution_state_non_windows_noop_parity() {
    assert_eq!(set_thread_execution_state(0), 0);
    assert_eq!(set_thread_execution_state(ES_CONTINUOUS), ES_CONTINUOUS);

    let lockdown_flags = ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED;
    assert_eq!(set_thread_execution_state(lockdown_flags), lockdown_flags);

    let away_flags = ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_USER_PRESENT;
    assert_eq!(set_thread_execution_state(away_flags), away_flags);
    assert_eq!(set_thread_execution_state(u32::MAX), u32::MAX);
}

#[cfg(windows)]
#[test]
fn test_set_thread_execution_state_windows_native_execution() {
    let prev = set_thread_execution_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    assert_ne!(prev, 0);

    let restored = set_thread_execution_state(ES_CONTINUOUS);
    assert_ne!(restored, 0);
}
