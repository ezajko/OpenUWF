//! Package MaintenanceRunner Lifecycle & Re-Entrancy Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::{mpsc, Arc};

use openuwf_protocol::{MaintenanceConfig, OuwfError};
use openuwf_service::MaintenanceRunner;

#[test]
fn test_maintenance_runner_idle_and_nominal_run() {
    let cfg = MaintenanceConfig {
        script_runner_path: String::from(
            r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
        ),
        execution_timeout_seconds: 900,
        ..Default::default()
    };

    let runner = MaintenanceRunner::new(cfg);
    assert!(!runner.is_active());

    let mut captured_timeout = 0;
    let mut captured_profile = String::new();
    let mut captured_path = String::new();

    runner
        .trigger_maintenance_with("lab-weekly", |path, profile, timeout| {
            assert!(runner.is_active());
            captured_path = path.to_string();
            captured_profile = profile.to_string();
            captured_timeout = timeout;
            Ok(())
        })
        .unwrap();

    assert!(!runner.is_active());
    assert_eq!(captured_profile, "lab-weekly");
    assert_eq!(captured_timeout, 900);
    assert!(captured_path.contains("WindowsPowerShell"));
    assert!(runner.trigger_maintenance("default").is_ok());
    assert!(!runner.is_active());
}

#[test]
fn test_maintenance_runner_rejects_concurrent_reentry() {
    let runner = Arc::new(MaintenanceRunner::new(MaintenanceConfig::default()));
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let r_worker = Arc::clone(&runner);
    let handle = std::thread::spawn(move || {
        r_worker.trigger_maintenance_with("primary-run", |_, _, _| {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        })
    });

    started_rx.recv().unwrap();
    assert!(runner.is_active());

    // Concurrent re-entry must fail deterministically with STATUS_DEVICE_ALREADY_ATTACHED (0xC00000A2).
    let reentry_err = runner.trigger_maintenance("concurrent-run").unwrap_err();
    assert_eq!(reentry_err, OuwfError::IoctlFailed { status: 0xC00000A2 });
    assert!(runner.is_active());

    release_tx.send(()).unwrap();
    assert!(handle.join().unwrap().is_ok());
    assert!(!runner.is_active());

    // Subsequent execution after completion succeeds cleanly.
    assert!(runner.trigger_maintenance("post-release").is_ok());
}

#[test]
fn test_maintenance_runner_resets_active_flag_on_error_and_panic() {
    let runner = MaintenanceRunner::new(MaintenanceConfig::default());

    let err = runner
        .trigger_maintenance_with("failing-run", |_, _, _| {
            Err(OuwfError::IoctlFailed { status: 0xC0000022 })
        })
        .unwrap_err();
    assert_eq!(err, OuwfError::IoctlFailed { status: 0xC0000022 });
    assert!(!runner.is_active());

    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = runner.trigger_maintenance_with("panicking-run", |_, _, _| {
            panic!("simulated maintenance panic");
        });
    }));
    assert!(panic_res.is_err());
    assert!(!runner.is_active());
    assert!(runner.trigger_maintenance("recovered").is_ok());
}
