//! Host & Windows-Native Contract Tests for `openuwf-win32` SCM & Console Control Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openuwf_protocol::{ConfigError, OuwfError};
#[cfg(not(windows))]
use openuwf_win32::STATUS_NOT_SUPPORTED;
use openuwf_win32::{
    is_stop_console_ctrl_event, run_windows_service, wait_for_stop_signal, ConsoleCtrlHookGuard,
    ScmServiceConfig, DEFAULT_SCM_START_WAIT_HINT_MS, DEFAULT_SCM_STOP_WAIT_HINT_MS,
    DEFAULT_SERVICE_NAME, DEFAULT_SHUTDOWN_POLL_MS,
};

#[test]
fn test_scm_guards_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ConsoleCtrlHookGuard>();
}

#[test]
fn test_scm_service_config_defaults_and_validation() {
    let cfg = ScmServiceConfig::default();
    assert_eq!(cfg.service_name, DEFAULT_SERVICE_NAME);
    assert_eq!(cfg.start_wait_hint_ms, DEFAULT_SCM_START_WAIT_HINT_MS);
    assert_eq!(cfg.stop_wait_hint_ms, DEFAULT_SCM_STOP_WAIT_HINT_MS);
    assert_eq!(cfg.shutdown_poll_ms, DEFAULT_SHUTDOWN_POLL_MS);
    assert!(cfg.validate().is_ok());

    let empty_name = ScmServiceConfig {
        service_name: String::from("  "),
        ..ScmServiceConfig::default()
    };
    assert!(empty_name.validate().is_err());

    let nul_name = ScmServiceConfig {
        service_name: String::from("OpenUWF\0Svc"),
        ..ScmServiceConfig::default()
    };
    assert!(nul_name.validate().is_err());

    let huge_hint = ScmServiceConfig {
        stop_wait_hint_ms: u64::from(u32::MAX) + 1,
        ..ScmServiceConfig::default()
    };
    assert!(huge_hint.validate().is_err());

    let zero_poll = ScmServiceConfig {
        shutdown_poll_ms: 0,
        ..ScmServiceConfig::default()
    };
    assert!(zero_poll.validate().is_err());
}

#[test]
fn test_console_ctrl_event_classification_and_stop_waiter() {
    assert!(is_stop_console_ctrl_event(0)); // CTRL_C_EVENT
    assert!(is_stop_console_ctrl_event(1)); // CTRL_BREAK_EVENT
    assert!(is_stop_console_ctrl_event(2)); // CTRL_CLOSE_EVENT
    assert!(is_stop_console_ctrl_event(6)); // CTRL_SHUTDOWN_EVENT
    assert!(!is_stop_console_ctrl_event(5)); // CTRL_LOGOFF_EVENT should not stop Session 0 service

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        stop_clone.store(true, Ordering::SeqCst);
    });
    wait_for_stop_signal(&stop, Duration::from_millis(10));
    assert!(stop.load(Ordering::SeqCst));
    trigger.join().unwrap();
}

#[test]
fn test_run_windows_service_rejects_invalid_config_before_scm() {
    let invalid = ScmServiceConfig {
        service_name: String::new(),
        ..ScmServiceConfig::default()
    };
    let err =
        run_windows_service(&invalid, Arc::new(AtomicBool::new(false)), |_| Ok(())).unwrap_err();
    assert!(matches!(
        err,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_scm_and_console_ctrl_non_windows_return_not_supported() {
    let expected = OuwfError::IoctlFailed {
        status: STATUS_NOT_SUPPORTED,
    };
    assert_eq!(
        ConsoleCtrlHookGuard::install(Arc::new(AtomicBool::new(false))).unwrap_err(),
        expected
    );
    assert_eq!(
        run_windows_service(
            &ScmServiceConfig::default(),
            Arc::new(AtomicBool::new(false)),
            |_| Ok(())
        )
        .unwrap_err(),
        expected
    );
}
