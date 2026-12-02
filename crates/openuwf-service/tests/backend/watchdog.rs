//! Overlay Watchdog Threshold & Stop Signal Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use openuwf_protocol::{OverlayConfig, OverlayTelemetryDto, WatchdogConfig};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::watchdog::{OverlayWatchdog, WatchdogAction};

#[test]
fn test_watchdog_normal_threshold() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    // Set 25% usage (well below 80%)
    *backend.overlay_telemetry.write().unwrap() = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 256 * 1024 * 1024,
        tier1_ram_max_bytes: 1024 * 1024 * 1024,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
        usage_percentage: 25.0,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };

    let watchdog = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );

    let action = watchdog.evaluate_once();
    assert_eq!(action, WatchdogAction::Normal);
}

#[test]
fn test_watchdog_warning_toast_threshold() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    // Set 85% usage (between 80% and 92%)
    *backend.overlay_telemetry.write().unwrap() = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 850 * 1024 * 1024,
        tier1_ram_max_bytes: 1024 * 1024 * 1024,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
        usage_percentage: 85.0,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };

    let watchdog = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );

    let action = watchdog.evaluate_once();
    assert_eq!(action, WatchdogAction::WarningToast { usage_pct: 85.0 });
}

#[test]
fn test_watchdog_critical_reboot_threshold() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    // Set 95% usage (above 92% critical limit)
    *backend.overlay_telemetry.write().unwrap() = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 950 * 1024 * 1024,
        tier1_ram_max_bytes: 1024 * 1024 * 1024,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
        usage_percentage: 95.0,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };

    let watchdog = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );

    let action = watchdog.evaluate_once();
    assert_eq!(
        action,
        WatchdogAction::CriticalRebootTrigger {
            usage_pct: 95.0,
            countdown_secs: 60,
        }
    );
}

#[test]
fn test_watchdog_nan_usage_triggers_warning() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    backend.overlay_telemetry.write().unwrap().usage_percentage = f32::NAN;
    let wd = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::WarningToast { .. }
    ));
}

#[test]
fn test_watchdog_exact_boundaries_and_stop_signal() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    backend.overlay_telemetry.write().unwrap().usage_percentage = 80.0;
    let stop = Arc::new(AtomicBool::new(true));
    let wd = OverlayWatchdog::new(
        backend.clone(),
        OverlayConfig::default(),
        WatchdogConfig::default(),
        stop.clone(),
    );
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::WarningToast { .. }
    ));

    backend.overlay_telemetry.write().unwrap().usage_percentage = 92.0;
    assert!(matches!(
        wd.evaluate_once(),
        WatchdogAction::CriticalRebootTrigger { .. }
    ));

    stop.store(true, Ordering::SeqCst);
    wd.run_loop(|_| panic!("run_loop must exit immediately when stop_signal is true"));
}
