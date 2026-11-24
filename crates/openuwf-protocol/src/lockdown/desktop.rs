//! Subdomain 1.4: Desktop Shell & User Input Containment Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Declarative desktop user interface and input containment policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopPolicy {
    pub suppress_system_hotkeys: bool,
    pub disable_task_manager: bool,
    pub disable_lock_workstation: bool,
    pub disable_change_password: bool,
    pub hide_fast_user_switching: bool,
    pub clear_clipboard_on_focus_loss: bool,
    pub enable_display_affinity: bool,
    pub enable_watermark: bool,
    pub watermark_text_template: String,
    pub watermark_opacity: f32,
}

impl Default for DesktopPolicy {
    fn default() -> Self {
        Self {
            suppress_system_hotkeys: true,
            disable_task_manager: true,
            disable_lock_workstation: true,
            disable_change_password: true,
            hide_fast_user_switching: true,
            clear_clipboard_on_focus_loss: true,
            enable_display_affinity: true,
            enable_watermark: false,
            watermark_text_template: String::from("{HOSTNAME} | {USERNAME} | {TIMESTAMP}"),
            watermark_opacity: 0.15,
        }
    }
}

impl DesktopPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.watermark_opacity < 0.0 || self.watermark_opacity > 1.0 {
            return Err(ConfigError::InvalidValue(
                "watermark_opacity must be between 0.0 and 1.0",
            ));
        }
        if self.enable_watermark && self.watermark_text_template.is_empty() {
            return Err(ConfigError::MissingRequired(
                "watermark_text_template cannot be empty when enable_watermark is true",
            ));
        }
        Ok(())
    }
}
