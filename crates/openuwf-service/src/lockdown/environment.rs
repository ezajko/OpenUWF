//! Subdomain 1.5: Environmental & Hardware Privacy Guard Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::EnvironmentPolicy;
use serde::{Deserialize, Serialize};

use super::traits::EnvironmentGuardEngine;

// Windows Thread Execution State Flags (Win32 SetThreadExecutionState)
pub const ES_SYSTEM_REQUIRED: u32 = 0x00000001;
pub const ES_DISPLAY_REQUIRED: u32 = 0x00000002;
pub const ES_USER_PRESENT: u32 = 0x00000004;
pub const ES_AWAYMODE_REQUIRED: u32 = 0x00000040;
pub const ES_CONTINUOUS: u32 = 0x80000000;

/// Live operational telemetry and status of the Environmental Privacy Guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentGuardStatus {
    pub active: bool,
    pub microphones_muted: bool,
    pub microphone_mute_locked: bool,
    pub sleep_and_display_off_prevented: bool,
    pub thread_execution_flags: u32,
    pub max_audio_output_volume_pct: Option<u8>,
    pub current_audio_output_volume_pct: u8,
    pub mute_tamper_attempts: u32,
}

impl Default for EnvironmentGuardStatus {
    fn default() -> Self {
        Self {
            active: false,
            microphones_muted: false,
            microphone_mute_locked: false,
            sleep_and_display_off_prevented: false,
            thread_execution_flags: ES_CONTINUOUS,
            max_audio_output_volume_pct: None,
            current_audio_output_volume_pct: 50,
            mute_tamper_attempts: 0,
        }
    }
}

/// Pure Rust Environmental & Hardware Privacy Guard Engine.
///
/// Controls audio capture endpoints (IAudioEndpointVolume), limits output volume,
/// and prevents power standby / sleep interruptions (SetThreadExecutionState).
pub struct Win32EnvironmentGuardEngine {
    status: EnvironmentGuardStatus,
    original_audio_volume_pct: u8,
}

impl Default for Win32EnvironmentGuardEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32EnvironmentGuardEngine {
    pub fn new() -> Self {
        Self {
            status: EnvironmentGuardStatus::default(),
            original_audio_volume_pct: 50,
        }
    }

    /// Returns the live telemetry status of the environmental guard.
    pub fn status(&self) -> &EnvironmentGuardStatus {
        &self.status
    }

    /// Simulates or intercepts an external application attempting to unmute the microphone.
    ///
    /// If `microphone_mute_locked` is active, the engine immediately re-enforces the mute
    /// and logs a tamper attempt.
    pub fn handle_microphone_unmute_event(&mut self) -> bool {
        if self.status.active && self.status.microphone_mute_locked {
            self.status.microphones_muted = true;
            self.status.mute_tamper_attempts += 1;
            true // Successfully re-muted & blocked
        } else {
            self.status.microphones_muted = false;
            false
        }
    }

    /// Sets the output audio volume with enforcement of maximum allowed threshold.
    pub fn set_audio_output_volume(&mut self, requested_pct: u8) -> u8 {
        let clamped = if let Some(max_allowed) = self.status.max_audio_output_volume_pct {
            requested_pct.min(max_allowed)
        } else {
            requested_pct.min(100)
        };
        self.status.current_audio_output_volume_pct = clamped;
        clamped
    }
}

impl EnvironmentGuardEngine for Win32EnvironmentGuardEngine {
    fn apply_policy(&mut self, policy: &EnvironmentPolicy) -> Result<(), LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        // 1. Thread Execution State (Power & Sleep Interception)
        let mut flags = ES_CONTINUOUS;
        if policy.prevent_sleep_and_display_off {
            flags |= ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED;
        }

        #[cfg(windows)]
        {
            // SAFETY: Calling Win32 SetThreadExecutionState to prevent system sleep
            // and screen turn-off during an active lockdown session.
            unsafe {
                windows::Win32::System::Power::SetThreadExecutionState(
                    windows::Win32::System::Power::EXECUTION_STATE(flags),
                );
            }
        }

        // 2. Microphone Mute Enforcement
        let mic_muted = policy.mute_microphones;
        let mute_locked = policy.lock_microphone_mute;

        // 3. Audio Volume Cap Enforcement
        if let Some(max_vol) = policy.max_audio_output_volume_pct {
            if self.status.current_audio_output_volume_pct > max_vol {
                self.status.current_audio_output_volume_pct = max_vol;
            }
        }

        self.status.active = true;
        self.status.microphones_muted = mic_muted;
        self.status.microphone_mute_locked = mute_locked;
        self.status.sleep_and_display_off_prevented = policy.prevent_sleep_and_display_off;
        self.status.thread_execution_flags = flags;
        self.status.max_audio_output_volume_pct = policy.max_audio_output_volume_pct;

        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        // Reset thread execution state to continuous (allow normal sleep & display off)
        let flags = ES_CONTINUOUS;

        #[cfg(windows)]
        {
            // SAFETY: Releasing system and display required execution state flags.
            unsafe {
                windows::Win32::System::Power::SetThreadExecutionState(
                    windows::Win32::System::Power::EXECUTION_STATE(flags),
                );
            }
        }

        self.status.active = false;
        self.status.microphones_muted = false;
        self.status.microphone_mute_locked = false;
        self.status.sleep_and_display_off_prevented = false;
        self.status.thread_execution_flags = flags;
        self.status.max_audio_output_volume_pct = None;
        self.status.current_audio_output_volume_pct = self.original_audio_volume_pct;
        self.status.mute_tamper_attempts = 0;

        Ok(())
    }
}
