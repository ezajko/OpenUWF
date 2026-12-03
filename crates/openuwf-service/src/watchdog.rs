//! Overlay Telemetry Watchdog & Crash Suppression Guard
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use openuwf_protocol::{OuwfError, OverlayConfig, WatchdogConfig};
use openuwf_win32::{initiate_system_shutdown, ShutdownConfig};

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

    /// Initiates a Windows system reboot using `WatchdogConfig::critical_reboot_delay_seconds`.
    pub fn trigger_critical_reboot(
        &self,
        custom_message: Option<&str>,
        force_close_apps: bool,
    ) -> Result<(), OuwfError> {
        let mut cfg = ShutdownConfig {
            timeout_secs: self.watchdog_config.critical_reboot_delay_seconds,
            force_close_apps,
            reboot_after_shutdown: true,
            ..ShutdownConfig::default()
        };
        if let Some(message) = custom_message {
            cfg.message = message.to_owned();
        }
        initiate_system_shutdown(&cfg)
    }
}
