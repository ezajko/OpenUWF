//! UI Configuration Model and Semantic Validation (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use serde::{Deserialize, Serialize};

use openuwf_protocol::error::ConfigError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiConfig {
    pub pipe_name: String,
    pub timeout_secs: u64,
    pub hotkey_modifiers: u32,
    pub hotkey_vkey: u32,
    pub stealth_mode: bool,
    pub show_tray_icon: bool,
    pub telemetry_refresh_ms: u64,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            pipe_name: String::from(r"\\.\pipe\OpenUWF_IPC"),
            timeout_secs: 15,
            hotkey_modifiers: 0x0007, // MOD_CONTROL | MOD_ALT | MOD_SHIFT
            hotkey_vkey: 0x55,        // 'U'
            stealth_mode: true,
            show_tray_icon: false,
            telemetry_refresh_ms: 2000,
        }
    }
}

impl UiConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.pipe_name.trim().is_empty()
            || !self.pipe_name.starts_with(r"\\.\pipe\")
            || self.pipe_name[r"\\.\pipe\".len()..].trim().is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "pipe_name must start with \\\\.\\pipe\\",
            ));
        }
        if self.timeout_secs == 0 {
            return Err(ConfigError::InvalidValue(
                "timeout_secs must be greater than 0",
            ));
        }
        if self.hotkey_modifiers == 0 || (self.hotkey_modifiers & !0x000F) != 0 {
            return Err(ConfigError::InvalidValue(
                "hotkey_modifiers must be a non-zero Win32 modifier mask (0x0001..=0x000F)",
            ));
        }
        if self.hotkey_vkey == 0 {
            return Err(ConfigError::InvalidValue("hotkey_vkey cannot be 0"));
        }
        if self.hotkey_vkey > 0xFE {
            return Err(ConfigError::InvalidValue("hotkey_vkey must be <= 0xFE"));
        }
        if self.telemetry_refresh_ms < 500 {
            return Err(ConfigError::InvalidValue(
                "telemetry_refresh_ms cannot be below 500ms",
            ));
        }
        Ok(())
    }
}
