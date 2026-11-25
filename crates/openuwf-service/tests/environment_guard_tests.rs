//! Environmental & Hardware Privacy Guard Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::EnvironmentPolicy;
use openuwf_service::lockdown::{
    EnvironmentGuardEngine, Win32EnvironmentGuardEngine, ES_CONTINUOUS, ES_DISPLAY_REQUIRED,
    ES_SYSTEM_REQUIRED,
};

#[test]
fn test_environment_guard_default_state() {
    let engine = Win32EnvironmentGuardEngine::new();
    let status = engine.status();

    assert!(!status.active);
    assert!(!status.microphones_muted);
    assert!(!status.microphone_mute_locked);
    assert!(!status.sleep_and_display_off_prevented);
    assert_eq!(status.thread_execution_flags, ES_CONTINUOUS);
    assert_eq!(status.mute_tamper_attempts, 0);
}

#[test]
fn test_environment_guard_apply_policy_and_clear() {
    let mut engine = Win32EnvironmentGuardEngine::new();
    let policy = EnvironmentPolicy {
        mute_microphones: true,
        lock_microphone_mute: true,
        prevent_sleep_and_display_off: true,
        max_audio_output_volume_pct: Some(40),
    };

    let result = engine.apply_policy(&policy);
    assert!(result.is_ok());

    let status = engine.status();
    assert!(status.active);
    assert!(status.microphones_muted);
    assert!(status.microphone_mute_locked);
    assert!(status.sleep_and_display_off_prevented);
    assert_eq!(
        status.thread_execution_flags,
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
    );
    assert_eq!(status.max_audio_output_volume_pct, Some(40));
    assert!(status.current_audio_output_volume_pct <= 40);

    // Clear policy
    let clear_res = engine.clear_policy();
    assert!(clear_res.is_ok());

    let status_cleared = engine.status();
    assert!(!status_cleared.active);
    assert!(!status_cleared.microphones_muted);
    assert!(!status_cleared.microphone_mute_locked);
    assert!(!status_cleared.sleep_and_display_off_prevented);
    assert_eq!(status_cleared.thread_execution_flags, ES_CONTINUOUS);
    assert_eq!(status_cleared.max_audio_output_volume_pct, None);
}

#[test]
fn test_environment_guard_microphone_mute_locking_and_tamper() {
    let mut engine = Win32EnvironmentGuardEngine::new();
    let policy = EnvironmentPolicy {
        mute_microphones: true,
        lock_microphone_mute: true,
        prevent_sleep_and_display_off: false,
        max_audio_output_volume_pct: None,
    };

    engine.apply_policy(&policy).unwrap();
    assert!(engine.status().microphones_muted);
    assert_eq!(engine.status().mute_tamper_attempts, 0);

    // Simulate an unauthorized application attempting to unmute
    let blocked = engine.handle_microphone_unmute_event();
    assert!(blocked, "Unmute event should be intercepted and blocked");
    assert!(engine.status().microphones_muted);
    assert_eq!(engine.status().mute_tamper_attempts, 1);

    // Second tamper attempt
    let blocked2 = engine.handle_microphone_unmute_event();
    assert!(blocked2);
    assert_eq!(engine.status().mute_tamper_attempts, 2);
}

#[test]
fn test_environment_guard_volume_clamping() {
    let mut engine = Win32EnvironmentGuardEngine::new();
    let policy = EnvironmentPolicy {
        mute_microphones: false,
        lock_microphone_mute: false,
        prevent_sleep_and_display_off: false,
        max_audio_output_volume_pct: Some(60),
    };

    engine.apply_policy(&policy).unwrap();

    // User attempts to crank volume to 100%
    let applied = engine.set_audio_output_volume(100);
    assert_eq!(applied, 60, "Volume must be clamped to policy maximum");
    assert_eq!(engine.status().current_audio_output_volume_pct, 60);

    // User sets volume below threshold
    let applied2 = engine.set_audio_output_volume(30);
    assert_eq!(applied2, 30);
    assert_eq!(engine.status().current_audio_output_volume_pct, 30);
}
