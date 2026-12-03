//! Win32 Power Management, Execution State & System Shutdown Shims
//!
//! Wraps `SetThreadExecutionState` and `InitiateSystemShutdownExW` (paired with
//! `SE_SHUTDOWN_NAME` privilege enablement via `OpenProcessToken` + `AdjustTokenPrivileges`).
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{ConfigError, OuwfError};

use crate::encode_utf16_null_terminated;
#[cfg(not(windows))]
use crate::STATUS_NOT_SUPPORTED;

pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
pub const ES_USER_PRESENT: u32 = 0x0000_0004;
pub const ES_AWAYMODE_REQUIRED: u32 = 0x0000_0040;
pub const ES_CONTINUOUS: u32 = 0x8000_0000;

/// Default reboot warning countdown passed to `InitiateSystemShutdownExW`.
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u32 = 15;
/// Maximum validated reboot countdown (24 hours).
pub const MAX_SHUTDOWN_TIMEOUT_SECS: u32 = 86_400;
/// Maximum display banner character count enforced before UTF-16 encoding.
pub const MAX_SHUTDOWN_MESSAGE_CHARS: usize = 512;
/// `SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_MAINTENANCE | SHTDN_REASON_FLAG_PLANNED`.
pub const SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE: u32 = 0x8004_0001;

/// Validated parameters controlling Win32 `InitiateSystemShutdownExW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownConfig {
    pub message: String,
    pub timeout_secs: u32,
    pub force_close_apps: bool,
    pub reboot_after_shutdown: bool,
    pub reason_flags: u32,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            message: String::from("OpenUWF automated maintenance reboot initiated"),
            timeout_secs: DEFAULT_SHUTDOWN_TIMEOUT_SECS,
            force_close_apps: true,
            reboot_after_shutdown: true,
            reason_flags: SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE,
        }
    }
}

impl ShutdownConfig {
    /// Validates banner text, interior NUL absence, and countdown bounds before any OS call.
    pub fn validate(&self) -> Result<(), OuwfError> {
        if self.message.trim().is_empty() {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Shutdown message must not be empty",
            )));
        }
        if self.message.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Shutdown message must not contain interior NUL characters",
            )));
        }
        if self.message.chars().count() > MAX_SHUTDOWN_MESSAGE_CHARS {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Shutdown message exceeds MAX_SHUTDOWN_MESSAGE_CHARS",
            )));
        }
        if self.timeout_secs > MAX_SHUTDOWN_TIMEOUT_SECS {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Shutdown timeout exceeds MAX_SHUTDOWN_TIMEOUT_SECS",
            )));
        }
        Ok(())
    }
}

/// Sets the calling thread's Win32 execution state to prevent idle sleep or display off.
///
/// On non-Windows platforms this is a safe no-op returning the requested flags.
pub fn set_thread_execution_state(flags: u32) -> u32 {
    #[cfg(windows)]
    {
        call_set_thread_execution_state(flags)
    }
    #[cfg(not(windows))]
    {
        flags
    }
}

/// Enables `SeShutdownPrivilege` on the current process token and initiates a local reboot/shutdown.
///
/// Validates `cfg` deterministically on all targets before branching on Windows vs non-Windows.
pub fn initiate_system_shutdown(cfg: &ShutdownConfig) -> Result<(), OuwfError> {
    cfg.validate()?;
    let msg_wide = encode_utf16_null_terminated(&cfg.message)?;

    #[cfg(windows)]
    {
        enable_shutdown_privilege()?;
        call_initiate_system_shutdown(&msg_wide, cfg)
    }
    #[cfg(not(windows))]
    {
        let _ = msg_wide;
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn call_set_thread_execution_state(flags: u32) -> u32 {
    // SAFETY:
    // 1. Invariants: SetThreadExecutionState accepts only a scalar EXECUTION_STATE bitmask.
    // 2. Thread/Token Cleanup: Kernel updates thread execution flags atomically; no handle is returned.
    // 3. Bounds: No pointers or memory buffers are passed across FFI.
    // 4. Error Propagation: Returns the previous EXECUTION_STATE mask (0 signals OS error).
    unsafe { windows_sys::Win32::System::Power::SetThreadExecutionState(flags) }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn enable_shutdown_privilege() -> Result<(), OuwfError> {
    use core::mem::size_of;
    use core::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LUID;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        SE_SHUTDOWN_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::handle::{last_error, OwnedHandle};

    let mut raw_token = null_mut();
    // SAFETY:
    // 1. Invariants: GetCurrentProcess returns a valid pseudo-handle; `raw_token` is initialized on stack.
    // 2. Thread/Token Cleanup: Opened handle is immediately bound to RAII OwnedHandle for CloseHandle on exit.
    // 3. Bounds: `OpenProcessToken` writes exactly one pointer-sized HANDLE into `&mut raw_token`.
    // 4. Error Propagation: Zero return reads `GetLastError()` immediately and maps to `OuwfError`.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        )
    };
    if opened == 0 {
        return Err(crate::win32_error_to_ouwf(last_error()));
    }
    let token = OwnedHandle::from_raw(raw_token).map_err(crate::win32_error_to_ouwf)?;

    let mut luid = LUID::default();
    // SAFETY:
    // 1. Invariants: `SE_SHUTDOWN_NAME` is a static NUL-terminated UTF-16 PCWSTR; `luid` is valid stack storage.
    // 2. Thread/Token Cleanup: No handle allocated here; `token` drops cleanly via OwnedHandle.
    // 3. Bounds: Writes one LUID struct into `&mut luid`.
    // 4. Error Propagation: Zero return immediately captures `GetLastError()` and returns `OuwfError`.
    let looked_up = unsafe { LookupPrivilegeValueW(null(), SE_SHUTDOWN_NAME, &mut luid) };
    if looked_up == 0 {
        return Err(crate::win32_error_to_ouwf(last_error()));
    }

    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY:
    // 1. Invariants: `token.as_raw()` is a live process token handle; `privileges` matches `PrivilegeCount == 1`.
    // 2. Thread/Token Cleanup: `token` is closed automatically by `OwnedHandle::drop` when leaving scope.
    // 3. Bounds: `BufferLength` matches `size_of::<TOKEN_PRIVILEGES>()`; optional previous state args are NULL.
    // 4. Error Propagation: Checks both BOOL == 0 and `GetLastError() != 0` (catches `ERROR_NOT_ALL_ASSIGNED`).
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.as_raw(),
            0,
            &privileges,
            size_of::<TOKEN_PRIVILEGES>() as u32,
            null_mut(),
            null_mut(),
        )
    };
    let err = last_error();
    if adjusted == 0 || err != 0 {
        return Err(crate::win32_error_to_ouwf(err));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn call_initiate_system_shutdown(msg_wide: &[u16], cfg: &ShutdownConfig) -> Result<(), OuwfError> {
    use core::ptr::null;
    use windows_sys::Win32::System::Shutdown::InitiateSystemShutdownExW;

    use crate::handle::last_error;

    let force_apps = i32::from(cfg.force_close_apps);
    let reboot_after = i32::from(cfg.reboot_after_shutdown);
    // SAFETY:
    // 1. Invariants: `msg_wide` was built via `encode_utf16_null_terminated` and ends with a trailing 0u16.
    // 2. Thread/Token Cleanup: Token cleanup completed prior to issuing system shutdown request.
    // 3. Bounds: `lpMachineName` is NULL (local system); message length validated against `MAX_SHUTDOWN_MESSAGE_CHARS`.
    // 4. Error Propagation: Zero return inspects `GetLastError()` immediately and maps to `OuwfError`.
    let ok = unsafe {
        InitiateSystemShutdownExW(
            null(),
            msg_wide.as_ptr(),
            cfg.timeout_secs,
            force_apps,
            reboot_after,
            cfg.reason_flags,
        )
    };
    if ok == 0 {
        return Err(crate::win32_error_to_ouwf(last_error()));
    }
    Ok(())
}
