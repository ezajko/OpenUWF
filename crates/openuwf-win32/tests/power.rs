//! Host & Windows-Native Contract Tests for `openuwf-win32` Power & Execution State FFI Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_win32::{
    set_thread_execution_state, ES_AWAYMODE_REQUIRED, ES_CONTINUOUS, ES_DISPLAY_REQUIRED,
    ES_SYSTEM_REQUIRED, ES_USER_PRESENT,
};

#[test]
fn test_win32_execution_state_constants_match_sdk_bitmasks() {
    assert_eq!(ES_SYSTEM_REQUIRED, 0x0000_0001);
    assert_eq!(ES_DISPLAY_REQUIRED, 0x0000_0002);
    assert_eq!(ES_USER_PRESENT, 0x0000_0004);
    assert_eq!(ES_AWAYMODE_REQUIRED, 0x0000_0040);
    assert_eq!(ES_CONTINUOUS, 0x8000_0000);

    // Every individual flag occupies a distinct non-overlapping bit.
    let flags = [
        ES_SYSTEM_REQUIRED,
        ES_DISPLAY_REQUIRED,
        ES_USER_PRESENT,
        ES_AWAYMODE_REQUIRED,
        ES_CONTINUOUS,
    ];
    let combined = flags.iter().copied().fold(0u32, |acc, f| acc | f);
    assert_eq!(combined.count_ones() as usize, flags.len());
}

#[cfg(not(windows))]
#[test]
fn test_set_thread_execution_state_non_windows_noop_parity() {
    assert_eq!(set_thread_execution_state(0), 0);
    assert_eq!(set_thread_execution_state(ES_CONTINUOUS), ES_CONTINUOUS);

    let lockdown_flags = ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED;
    assert_eq!(set_thread_execution_state(lockdown_flags), lockdown_flags);

    let away_flags = ES_CONTINUOUS | ES_AWAYMODE_REQUIRED | ES_USER_PRESENT;
    assert_eq!(set_thread_execution_state(away_flags), away_flags);
    assert_eq!(set_thread_execution_state(u32::MAX), u32::MAX);
}

#[cfg(windows)]
#[test]
fn test_set_thread_execution_state_windows_native_execution() {
    let prev = set_thread_execution_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    assert_ne!(prev, 0);

    let restored = set_thread_execution_state(ES_CONTINUOUS);
    assert_ne!(restored, 0);
}
