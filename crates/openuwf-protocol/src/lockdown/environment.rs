//! Subdomain 1.5: Environmental & Hardware Privacy Guard Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Declarative environment and hardware privacy policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentPolicy {
    pub mute_microphones: bool,
    pub lock_microphone_mute: bool,
    pub prevent_sleep_and_display_off: bool,
    pub max_audio_output_volume_pct: Option<u8>,
}

impl Default for EnvironmentPolicy {
    fn default() -> Self {
        Self {
            mute_microphones: true,
            lock_microphone_mute: true,
            prevent_sleep_and_display_off: true,
            max_audio_output_volume_pct: None,
        }
    }
}

impl EnvironmentPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(vol) = self.max_audio_output_volume_pct {
            if vol > 100 {
                return Err(ConfigError::InvalidValue(
                    "max_audio_output_volume_pct cannot exceed 100%",
                ));
            }
        }
        Ok(())
    }
}
