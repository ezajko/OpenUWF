//! Overlay Telemetry Watchdog & Crash Suppression Guard
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use openuwf_protocol::{OverlayConfig, WatchdogConfig};

use crate::backend::WriteFilterBackend;

#[derive(Debug, PartialEq)]
pub enum WatchdogAction {
    Normal,
    WarningToast { usage_pct: f32 },
    CriticalRebootTrigger { usage_pct: f32, countdown_secs: u32 },
}

pub struct OverlayWatchdog {
    backend: Arc<dyn WriteFilterBackend>,
    overlay_config: OverlayConfig,
    watchdog_config: WatchdogConfig,
    stop_signal: Arc<AtomicBool>,
}

impl OverlayWatchdog {
    pub fn new(
        backend: Arc<dyn WriteFilterBackend>,
        overlay_config: OverlayConfig,
        watchdog_config: WatchdogConfig,
        stop_signal: Arc<AtomicBool>,
    ) -> Self {
        Self {
            backend,
            overlay_config,
            watchdog_config,
            stop_signal,
        }
    }

    pub fn evaluate_once(&self) -> WatchdogAction {
        if let Ok(telemetry) = self.backend.get_overlay_telemetry() {
            if telemetry.usage_percentage.is_nan() {
                return WatchdogAction::WarningToast {
                    usage_pct: telemetry.usage_percentage,
                };
            }
            if telemetry.usage_percentage
                >= self.overlay_config.critical_reboot_threshold_percent as f32
            {
                WatchdogAction::CriticalRebootTrigger {
                    usage_pct: telemetry.usage_percentage,
                    countdown_secs: self.watchdog_config.critical_reboot_delay_seconds,
                }
            } else if telemetry.usage_percentage
                >= self.overlay_config.warning_threshold_percent as f32
            {
                WatchdogAction::WarningToast {
                    usage_pct: telemetry.usage_percentage,
                }
            } else {
                WatchdogAction::Normal
            }
        } else {
            WatchdogAction::Normal
        }
    }

    pub fn run_loop<F>(&self, mut callback: F)
    where
        F: FnMut(WatchdogAction),
    {
        while !self.stop_signal.load(Ordering::SeqCst) {
            let action = self.evaluate_once();
            callback(action);
            thread::sleep(Duration::from_millis(self.watchdog_config.poll_interval_ms));
        }
    }
}
