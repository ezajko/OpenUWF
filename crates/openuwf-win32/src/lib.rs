//! Audited Win32, COM, WFP, SetupAPI, SCM, and IOCTL FFI Isolation Shim
//!
//! All user-mode FFI calls live strictly in this crate (`#![deny(unsafe_code)]`),
//! while sibling user-mode crates remain `#![forbid(unsafe_code)]`. Every `unsafe`
//! block is isolated to thin FFI boundaries with explicit 4-point `// SAFETY:`
//! documentation and deterministic `OuwfError` mapping.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![deny(unsafe_code)]

use openuwf_protocol::{ConfigError, OuwfError};

pub mod ioctl;
pub mod lockdown;
pub mod pipe;
pub mod power;
pub mod scm;
pub mod vhd;
pub mod wmi;

pub use ioctl::{
    cluster_extents_to_lba_extents, parse_retrieval_pointers_buffer, FileClusterExtent,
    FileLbaExtent, FsctlRetrievalPointers, IoctlDeviceConfig, RetrievalPointersConfig,
    Win32DeviceHandle, DEFAULT_DEVICE_PATH, DEFAULT_MAX_IOCTL_IN_BYTES,
    DEFAULT_MAX_IOCTL_OUT_BYTES, DEFAULT_RETRIEVAL_GROWTH_RETRIES,
    DEFAULT_RETRIEVAL_INITIAL_CAPACITY_BYTES, DEFAULT_RETRIEVAL_MAX_EXTENTS,
};
pub use lockdown::{
    clear_win32_clipboard, delete_hklm_value, detect_hypervisor_cpuid,
    enforce_internal_single_display, parse_cpuid_hypervisor_leaf, set_hklm_dword_value,
    set_pnp_device_enabled, set_service_start_type, set_window_display_affinity,
    should_suppress_ll_keystroke, terminate_process_by_pid, HypervisorInfo,
    LowLevelKeyboardHookGuard, WfpFilterAction, WfpFilterSpec, WfpSessionHandle,
    DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE, DEFAULT_DISPLAY_AFFINITY_MONITOR,
    DEFAULT_DISPLAY_AFFINITY_NONE, DEFAULT_SERVICE_DISABLED_START_TYPE,
    DEFAULT_SERVICE_RESTORE_START_TYPE, DEFAULT_TERMINATION_EXIT_CODE, DEFAULT_WFP_FILTER_WEIGHT,
    DEFAULT_WFP_SESSION_NAME, SYSTEM_IDLE_PID, SYSTEM_KERNEL_PID,
};
pub use pipe::{
    NamedPipeClientConfig, NamedPipeServerConfig, Win32NamedPipeClient, Win32NamedPipeConnection,
    Win32NamedPipeListener, Win32NamedPipeServerInstance, DEFAULT_ADMIN_PIPE_PATH,
    DEFAULT_ADMIN_PIPE_SDDL, DEFAULT_PIPE_BUFFER_BYTES, DEFAULT_PIPE_CONNECT_RETRY_MS,
    DEFAULT_PIPE_MAX_INSTANCES, DEFAULT_PIPE_TIMEOUT_MS, DEFAULT_TELEMETRY_PIPE_PATH,
    DEFAULT_TELEMETRY_PIPE_SDDL, MAX_PIPE_INSTANCES,
};
pub use power::{
    initiate_system_shutdown, set_thread_execution_state, ShutdownConfig,
    DEFAULT_SHUTDOWN_TIMEOUT_SECS, ES_AWAYMODE_REQUIRED, ES_CONTINUOUS, ES_DISPLAY_REQUIRED,
    ES_SYSTEM_REQUIRED, ES_USER_PRESENT, MAX_SHUTDOWN_MESSAGE_CHARS, MAX_SHUTDOWN_TIMEOUT_SECS,
    SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE,
};
pub use scm::{
    is_stop_console_ctrl_event, run_windows_service, wait_for_stop_signal, ConsoleCtrlHookGuard,
    ScmServiceConfig, DEFAULT_SCM_START_WAIT_HINT_MS, DEFAULT_SCM_STOP_WAIT_HINT_MS,
    DEFAULT_SERVICE_NAME, DEFAULT_SHUTDOWN_POLL_MS,
};
pub use vhd::{
    parse_utf16_path_buffer, VirtualDiskConfig, VirtualDiskHandle, BYTES_PER_MIB,
    DEFAULT_VHD_BLOCK_SIZE_BYTES, DEFAULT_VHD_MAX_SIZE_MB, DEFAULT_VHD_MIN_SIZE_MB,
    DEFAULT_VHD_PHYSICAL_PATH_CHARS, DEFAULT_VHD_SECTOR_SIZE_BYTES,
};
pub use wmi::{
    parse_wmi_object_path, Win32WmiRegistrar, WmiInvokeResult, WmiObjectPayload, WmiProviderConfig,
    WmiProviderHandler, WmiVariantValue, DEFAULT_WMI_MAX_ARRAY_ITEMS, DEFAULT_WMI_NAMESPACE,
    DEFAULT_WMI_PROVIDER_NAME,
};

/// NTSTATUS indicating that an operation is unavailable on the current OS/platform.
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

/// Encodes a UTF-8 Rust string as NUL-terminated UTF-16 for Win32 `*W` APIs,
/// rejecting any interior NUL code units before an FFI call occurs.
pub fn encode_utf16_null_terminated(input: &str) -> Result<Vec<u16>, OuwfError> {
    if input.contains('\0') {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Win32 wide string must not contain interior NUL characters",
        )));
    }
    let mut wide: Vec<u16> = input.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Maps Win32 `GetLastError()` codes onto deterministic NTSTATUS-aligned `u32` values.
pub fn map_win32_error_to_ntstatus(win32_error: u32) -> u32 {
    match win32_error {
        2 | 3 => 0xC000_0034, // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND -> STATUS_OBJECT_NAME_NOT_FOUND
        5 => 0xC000_0022,     // ERROR_ACCESS_DENIED -> STATUS_ACCESS_DENIED
        50 => STATUS_NOT_SUPPORTED, // ERROR_NOT_SUPPORTED -> STATUS_NOT_SUPPORTED
        80 => 0xC000_0035,    // ERROR_FILE_EXISTS -> STATUS_OBJECT_NAME_COLLISION
        87 => 0xC000_000D,    // ERROR_INVALID_PARAMETER -> STATUS_INVALID_PARAMETER
        122 | 234 => 0xC000_0023, // ERROR_INSUFFICIENT_BUFFER / ERROR_MORE_DATA -> STATUS_BUFFER_TOO_SMALL
        1300 | 1314 => 0xC000_0061, // ERROR_NOT_ALL_ASSIGNED / ERROR_PRIVILEGE_NOT_HELD -> STATUS_PRIVILEGE_NOT_HELD
        other => 0xC007_0000 | (other & 0xFFFF),
    }
}

/// Converts a Win32 error code into `OuwfError::IoctlFailed`.
#[cfg(windows)]
pub(crate) fn win32_error_to_ouwf(win32_error: u32) -> OuwfError {
    OuwfError::IoctlFailed {
        status: map_win32_error_to_ntstatus(win32_error),
    }
}

#[cfg(windows)]
pub(crate) mod handle {
    use core::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };

    /// RAII wrapper owning a validated Win32 `HANDLE` stored as an integer slot so enclosing
    /// mutex-synchronized wrappers remain `Send + Sync` without `unsafe impl`.
    #[derive(Debug)]
    pub(crate) struct OwnedHandle {
        raw: usize,
    }

    impl OwnedHandle {
        /// Wraps a newly created handle after rejecting null and `INVALID_HANDLE_VALUE`.
        pub(crate) fn from_raw(handle: HANDLE) -> Result<Self, u32> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(last_error());
            }
            Ok(Self {
                raw: handle as usize,
            })
        }

        pub(crate) fn as_raw(&self) -> HANDLE {
            self.raw as HANDLE
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn open_file_raw(
        path_wide: &[u16],
        desired_access: u32,
        share_mode: u32,
    ) -> Result<OwnedHandle, u32> {
        // SAFETY:
        // 1. Invariants: `path_wide` was validated via `encode_utf16_null_terminated` and ends with 0u16.
        // 2. Thread/Token Cleanup: Returned handle is immediately wrapped in `OwnedHandle` for `CloseHandle` on Drop.
        // 3. Bounds: SecurityAttributes and TemplateFile are NULL; path ends at NUL terminator.
        // 4. Error Propagation: Null / `INVALID_HANDLE_VALUE` captures `GetLastError()` immediately via `from_raw`.
        let raw = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                desired_access,
                share_mode,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        OwnedHandle::from_raw(raw)
    }

    #[allow(unsafe_code)]
    pub(crate) fn last_error() -> u32 {
        // SAFETY:
        // 1. Invariants: GetLastError takes no pointer inputs and reads the calling thread's TEB slot.
        // 2. Thread/Token Cleanup: Pure TEB read; no OS handles or allocations acquired.
        // 3. Bounds: Returns a scalar u32 WIN32_ERROR value without slicing memory.
        // 4. Error Propagation: Returned Win32 code is immediately mapped to OuwfError by callers.
        unsafe { GetLastError() }
    }

    /// Checks whether the current thread's active impersonation token belongs to Builtin Administrators.
    #[allow(unsafe_code)]
    pub(crate) fn is_current_thread_token_admin() -> Result<bool, u32> {
        use windows_sys::Win32::Security::{
            CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid,
            SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        let mut raw_token = null_mut();
        // SAFETY:
        // 1. Invariants: Caller holds an active impersonation context; `raw_token` is stack-allocated.
        // 2. Thread/Token Cleanup: Opened token handle wraps immediately in `OwnedHandle` (`CloseHandle` on Drop).
        // 3. Bounds: Writes one HANDLE into `&mut raw_token`; `openasself = 1` opens using process context.
        // 4. Error Propagation: Zero return returns `GetLastError()` immediately.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw_token) };
        if opened == 0 {
            return Err(last_error());
        }
        let token = OwnedHandle::from_raw(raw_token)?;

        let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut cb_sid: u32 = SECURITY_MAX_SID_SIZE;
        // SAFETY:
        // 1. Invariants: `sid_buf` has `SECURITY_MAX_SID_SIZE` bytes and `cb_sid` equals its capacity.
        // 2. Thread/Token Cleanup: Pure stack SID buffer; `token` releases via `OwnedHandle`.
        // 3. Bounds: Writes at most `SECURITY_MAX_SID_SIZE` bytes.
        // 4. Error Propagation: Zero return reads `GetLastError()` immediately.
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut cb_sid,
            )
        };
        if sid_ok == 0 {
            return Err(last_error());
        }

        let mut is_member: i32 = 0;
        // SAFETY:
        // 1. Invariants: `token.as_raw()` is an open impersonation token; `sid_buf` contains Builtin Admins SID.
        // 2. Thread/Token Cleanup: `token` drops unconditionally on scope exit.
        // 3. Bounds: Writes one scalar BOOL to `&mut is_member`.
        // 4. Error Propagation: Zero return reads `GetLastError()` immediately.
        let checked = unsafe {
            CheckTokenMembership(token.as_raw(), sid_buf.as_mut_ptr().cast(), &mut is_member)
        };
        if checked == 0 {
            return Err(last_error());
        }
        Ok(is_member != 0)
    }

    impl Drop for OwnedHandle {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.raw != 0 {
                let handle = self.raw as HANDLE;
                self.raw = 0;
                // SAFETY:
                // 1. Invariants: `handle` was validated non-null and != INVALID_HANDLE_VALUE in from_raw.
                // 2. Thread/Token Cleanup: OwnedHandle holds unique ownership and zeros `self.raw` before closing.
                // 3. Bounds: CloseHandle accepts a single scalar HANDLE with no buffer parameters.
                // 4. Error Propagation: Drop cannot propagate errors; reclamation executes unconditionally on drop.
                let _: i32 = unsafe { CloseHandle(handle) };
            }
        }
    }
}
