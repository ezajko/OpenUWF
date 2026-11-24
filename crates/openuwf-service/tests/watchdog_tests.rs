//! Overlay Watchdog Threshold Integration Tests for openuwf-service
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::AtomicBool;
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
    assert_eq!(
        action,
        WatchdogAction::WarningToast { usage_pct: 85.0 }
    );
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
