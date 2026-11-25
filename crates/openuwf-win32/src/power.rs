//! Win32 Power & Execution State FFI Wrapper
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
pub const ES_USER_PRESENT: u32 = 0x0000_0004;
pub const ES_AWAYMODE_REQUIRED: u32 = 0x0000_0040;
pub const ES_CONTINUOUS: u32 = 0x8000_0000;

/// Sets the calling thread's Win32 execution state to prevent idle sleep or display off.
///
/// On non-Windows platforms this is a safe no-op returning the requested flags.
#[allow(unused_variables)]
pub fn set_thread_execution_state(flags: u32) -> u32 {
    #[cfg(windows)]
    {
        // Phase D: Bind SetThreadExecutionState via windows-sys / windows crate.
        flags
    }
    #[cfg(not(windows))]
    {
        flags
    }
}
