//! Win32 SDDL-Secured Named Pipe Server, Impersonation & `WaitNamedPipeW` Client Shims
//!
//! Backs the OpenUWF Session 0 dual-pipe architecture (`OpenUWF_IPC` Admin endpoint
//! and `OpenUWF_Telemetry` unprivileged endpoint) with RAII SDDL security descriptors,
//! `RevertToSelf` impersonation guards, and timeout-bounded `WaitNamedPipeW` connections.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{self, Read, Write};

use openuwf_protocol::{ConfigError, OuwfError, ServiceConfig};

use crate::{encode_utf16_null_terminated, STATUS_NOT_SUPPORTED};

/// Default privileged Windows Named Pipe path.
pub const DEFAULT_ADMIN_PIPE_PATH: &str = r"\\.\pipe\OpenUWF_IPC";
/// Default unprivileged telemetry Windows Named Pipe path.
pub const DEFAULT_TELEMETRY_PIPE_PATH: &str = r"\\.\pipe\OpenUWF_Telemetry";
/// Default SDDL ACL granting full access strictly to SYSTEM (`SY`) and Builtin Admins (`BA`).
pub const DEFAULT_ADMIN_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
/// Default telemetry pipe SDDL granting `SY`/`BA` full access and Authenticated Users (`AU`) R/W.
pub const DEFAULT_TELEMETRY_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
/// Default concurrent server instance limit matching `ServiceConfig::max_concurrent_ipc_clients`.
pub const DEFAULT_PIPE_MAX_INSTANCES: u32 = 16;
/// Maximum Win32 `CreateNamedPipeW` instance cap (`PIPE_UNLIMITED_INSTANCES`).
pub const MAX_PIPE_INSTANCES: u32 = 255;
/// Default duplex kernel pipe buffer size (64 KiB).
pub const DEFAULT_PIPE_BUFFER_BYTES: u32 = 65_536;
/// Default Win32 pipe wait timeout (5 seconds).
pub const DEFAULT_PIPE_TIMEOUT_MS: u32 = 5_000;
/// Default backoff interval between transient pipe connection retries.
pub const DEFAULT_PIPE_CONNECT_RETRY_MS: u64 = 50;

fn validate_pipe_path(pipe_path: &str) -> Result<(), OuwfError> {
    let trimmed = pipe_path.trim();
    let Some(suffix) = trimmed.strip_prefix(r"\\.\pipe\") else {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Named pipe path must start with \\\\.\\pipe\\",
        )));
    };
    if suffix.trim().is_empty() {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Named pipe name after \\\\.\\pipe\\ must not be empty",
        )));
    }
    if trimmed.contains('\0') {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Named pipe path must not contain interior NUL characters",
        )));
    }
    Ok(())
}

/// Validated configuration for a Win32 SDDL-protected Named Pipe listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPipeServerConfig {
    pub pipe_path: String,
    pub sddl: String,
    pub max_instances: u32,
    pub out_buffer_bytes: u32,
    pub in_buffer_bytes: u32,
    pub default_timeout_ms: u32,
    pub reject_remote_clients: bool,
}

impl Default for NamedPipeServerConfig {
    fn default() -> Self {
        Self::admin_default()
    }
}

impl NamedPipeServerConfig {
    /// Returns the default configuration for the privileged `OpenUWF_IPC` admin pipe.
    pub fn admin_default() -> Self {
        Self {
            pipe_path: String::from(DEFAULT_ADMIN_PIPE_PATH),
            sddl: String::from(DEFAULT_ADMIN_PIPE_SDDL),
            max_instances: DEFAULT_PIPE_MAX_INSTANCES,
            out_buffer_bytes: DEFAULT_PIPE_BUFFER_BYTES,
            in_buffer_bytes: DEFAULT_PIPE_BUFFER_BYTES,
            default_timeout_ms: DEFAULT_PIPE_TIMEOUT_MS,
            reject_remote_clients: true,
        }
    }

    /// Returns the default configuration for the unprivileged `OpenUWF_Telemetry` pipe.
    pub fn telemetry_default() -> Self {
        Self {
            pipe_path: String::from(DEFAULT_TELEMETRY_PIPE_PATH),
            sddl: String::from(DEFAULT_TELEMETRY_PIPE_SDDL),
            max_instances: DEFAULT_PIPE_MAX_INSTANCES,
            out_buffer_bytes: DEFAULT_PIPE_BUFFER_BYTES,
            in_buffer_bytes: DEFAULT_PIPE_BUFFER_BYTES,
            default_timeout_ms: DEFAULT_PIPE_TIMEOUT_MS,
            reject_remote_clients: true,
        }
    }

    /// Builds and validates a server configuration from `ServiceConfig` for either endpoint role.
    pub fn for_endpoint(service: &ServiceConfig, is_admin: bool) -> Result<Self, OuwfError> {
        let mut cfg = if is_admin {
            Self {
                pipe_path: service.pipe_name.clone(),
                ..Self::admin_default()
            }
        } else {
            Self {
                pipe_path: service.telemetry_pipe_name.clone(),
                ..Self::telemetry_default()
            }
        };
        cfg.max_instances = service.max_concurrent_ipc_clients.min(MAX_PIPE_INSTANCES);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates pipe path, SDDL string, instance bounds, buffer capacities, and timeout.
    pub fn validate(&self) -> Result<(), OuwfError> {
        validate_pipe_path(&self.pipe_path)?;
        if self.sddl.trim().is_empty() || self.sddl.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe SDDL must be non-empty without interior NULs",
            )));
        }
        if self.max_instances == 0 || self.max_instances > MAX_PIPE_INSTANCES {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe max_instances must be within 1..=255",
            )));
        }
        if self.out_buffer_bytes == 0 || self.in_buffer_bytes == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe buffer sizes must be non-zero",
            )));
        }
        if self.default_timeout_ms == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe default_timeout_ms must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Validated client connection configuration for `WaitNamedPipeW` + `CreateFileW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPipeClientConfig {
    pub pipe_path: String,
    pub timeout_ms: u32,
    pub retry_backoff_ms: u64,
}

impl Default for NamedPipeClientConfig {
    fn default() -> Self {
        Self {
            pipe_path: String::from(DEFAULT_ADMIN_PIPE_PATH),
            timeout_ms: DEFAULT_PIPE_TIMEOUT_MS,
            retry_backoff_ms: DEFAULT_PIPE_CONNECT_RETRY_MS,
        }
    }
}

impl NamedPipeClientConfig {
    /// Validates target pipe path, wait timeout, and retry backoff bounds.
    pub fn validate(&self) -> Result<(), OuwfError> {
        validate_pipe_path(&self.pipe_path)?;
        if self.timeout_ms == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe client timeout_ms must be non-zero",
            )));
        }
        if self.retry_backoff_ms == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Named pipe client retry_backoff_ms must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Configured Win32 SDDL Named Pipe listener factory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win32NamedPipeListener {
    config: NamedPipeServerConfig,
}

impl Win32NamedPipeListener {
    /// Constructs a validated listener configuration.
    pub fn new(config: NamedPipeServerConfig) -> Result<Self, OuwfError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the validated server pipe configuration.
    pub fn config(&self) -> &NamedPipeServerConfig {
        &self.config
    }

    /// Creates a new SDDL-protected Win32 server pipe instance via `CreateNamedPipeW`.
    pub fn create_instance(&self) -> Result<Win32NamedPipeServerInstance, OuwfError> {
        self.config.validate()?;
        let path_wide = encode_utf16_null_terminated(self.config.pipe_path.trim())?;
        let sddl_wide = encode_utf16_null_terminated(self.config.sddl.trim())?;

        #[cfg(windows)]
        {
            let handle = create_named_pipe_instance_win32(&path_wide, &sddl_wide, &self.config)?;
            Ok(Win32NamedPipeServerInstance { handle })
        }
        #[cfg(not(windows))]
        {
            let _ = (path_wide, sddl_wide);
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

/// Owning RAII handle for a single Win32 `CreateNamedPipeW` server instance.
#[derive(Debug)]
pub struct Win32NamedPipeServerInstance {
    #[cfg(windows)]
    handle: crate::handle::OwnedHandle,
    #[cfg(not(windows))]
    _unconstructible: (),
}

impl Win32NamedPipeServerInstance {
    /// Waits for a client connection via `ConnectNamedPipe` and yields an RAII pipe session.
    pub fn accept(&self) -> Result<Win32NamedPipeConnection<'_>, OuwfError> {
        #[cfg(windows)]
        {
            connect_named_pipe_win32(&self.handle)?;
            Ok(Win32NamedPipeConnection { instance: self })
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

/// Active accepted client connection over a `Win32NamedPipeServerInstance`.
///
/// Automatically flushes buffers and disconnects the client on `Drop`.
#[derive(Debug)]
pub struct Win32NamedPipeConnection<'a> {
    instance: &'a Win32NamedPipeServerInstance,
}

impl Win32NamedPipeConnection<'_> {
    /// Impersonates the connected pipe client strictly inside an RAII `RevertToSelf` scope
    /// and verifies membership in `WinBuiltinAdministratorsSid`.
    pub fn is_client_elevated_admin(&self) -> Result<bool, OuwfError> {
        #[cfg(windows)]
        {
            check_pipe_client_admin_win32(&self.instance.handle)
        }
        #[cfg(not(windows))]
        {
            let _ = self.instance;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

impl Drop for Win32NamedPipeConnection<'_> {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let _ = flush_handle_win32(&self.instance.handle);
            disconnect_named_pipe_win32(&self.instance.handle);
        }
        #[cfg(not(windows))]
        {
            let _ = self.instance;
        }
    }
}

impl Read for Win32NamedPipeConnection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            read_handle_win32(&self.instance.handle, buf)
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, self.instance);
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

impl Write for Win32NamedPipeConnection<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            write_handle_win32(&self.instance.handle, buf)
        }
        #[cfg(not(windows))]
        {
            let _ = (buf, self.instance);
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            flush_handle_win32(&self.instance.handle)
        }
        #[cfg(not(windows))]
        {
            let _ = self.instance;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

/// Connected Win32 Named Pipe client backed by `WaitNamedPipeW` + `CreateFileW`.
#[derive(Debug)]
pub struct Win32NamedPipeClient {
    #[cfg(windows)]
    handle: crate::handle::OwnedHandle,
    #[cfg(not(windows))]
    _unconstructible: (),
}

impl Win32NamedPipeClient {
    /// Connects to a Win32 Named Pipe instance, waiting via `WaitNamedPipeW` up to `config.timeout_ms`.
    pub fn connect(config: &NamedPipeClientConfig) -> Result<Self, OuwfError> {
        config.validate()?;
        let path_wide = encode_utf16_null_terminated(config.pipe_path.trim())?;

        #[cfg(windows)]
        {
            let handle = connect_pipe_client_win32(&path_wide, config)?;
            Ok(Self { handle })
        }
        #[cfg(not(windows))]
        {
            let _ = path_wide;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

impl Read for Win32NamedPipeClient {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            read_handle_win32(&self.handle, buf)
        }
        #[cfg(not(windows))]
        {
            let _ = buf;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

impl Write for Win32NamedPipeClient {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            write_handle_win32(&self.handle, buf)
        }
        #[cfg(not(windows))]
        {
            let _ = buf;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            flush_handle_win32(&self.handle)
        }
        #[cfg(not(windows))]
        {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

#[cfg(windows)]
mod win32_impl {
    use core::mem::size_of;
    use core::ptr::null_mut;
    use std::io;
    use std::time::{Duration, Instant};

    use openuwf_protocol::OuwfError;
    use windows_sys::Win32::Foundation::{
        LocalFree, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, GENERIC_READ,
        GENERIC_WRITE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, RevertToSelf, WinBuiltinAdministratorsSid,
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
        WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    use super::{NamedPipeClientConfig, NamedPipeServerConfig};
    use crate::handle::{last_error, open_file_raw, OwnedHandle};
    use crate::win32_error_to_ouwf;

    struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSecurityDescriptor {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                let sd = self.0;
                self.0 = null_mut();
                // SAFETY:
                // 1. Invariants: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW and non-null.
                // 2. Thread/Token Cleanup: Owned exclusively by this RAII guard and cleared prior to LocalFree.
                // 3. Bounds: Single HLOCAL allocation pointer passed directly to LocalFree.
                // 4. Error Propagation: Drop cannot fail; heap security descriptor is freed deterministically.
                let _ = unsafe { LocalFree(sd) };
            }
        }
    }

    struct ImpersonationGuard;

    impl Drop for ImpersonationGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY:
            // 1. Invariants: Armed strictly after ImpersonateNamedPipeClient returned non-zero on this thread.
            // 2. Thread/Token Cleanup: Unconditionally calls RevertToSelf() before returning to caller even on errors.
            // 3. Bounds: Zero arguments / no pointers.
            // 4. Error Propagation: Drop reverts thread token unconditionally on scope exit.
            let _: i32 = unsafe { RevertToSelf() };
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn create_named_pipe_instance_win32(
        path_wide: &[u16],
        sddl_wide: &[u16],
        cfg: &NamedPipeServerConfig,
    ) -> Result<OwnedHandle, OuwfError> {
        let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY:
        // 1. Invariants: `sddl_wide` is NUL-terminated UTF-16; `raw_sd` is initialized stack storage.
        // 2. Thread/Token Cleanup: Non-null `raw_sd` is immediately guarded by LocalSecurityDescriptor -> LocalFree.
        // 3. Bounds: Reads `sddl_wide` up to trailing 0u16 and writes one pointer to `&mut raw_sd`.
        // 4. Error Propagation: Zero return reads `GetLastError()` immediately into `OuwfError`.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw_sd,
                null_mut(),
            )
        };
        if sd_ok == 0 || raw_sd.is_null() {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let sd_guard = LocalSecurityDescriptor(raw_sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_guard.0,
            bInheritHandle: 0,
        };
        let mut pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT;
        if cfg.reject_remote_clients {
            pipe_mode |= PIPE_REJECT_REMOTE_CLIENTS;
        }

        // SAFETY:
        // 1. Invariants: `path_wide` is NUL-terminated UTF-16; `sa.lpSecurityDescriptor` remains valid via `sd_guard`.
        // 2. Thread/Token Cleanup: Returned handle wraps into `OwnedHandle` (`CloseHandle` on Drop); `sd_guard` frees via `LocalFree`.
        // 3. Bounds: All buffer sizes, instance counts, and timeouts were validated in `NamedPipeServerConfig::validate`.
        // 4. Error Propagation: Null / `INVALID_HANDLE_VALUE` checks `GetLastError()` immediately via `from_raw`.
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                path_wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                pipe_mode,
                cfg.max_instances,
                cfg.out_buffer_bytes,
                cfg.in_buffer_bytes,
                cfg.default_timeout_ms,
                &sa,
            )
        };
        OwnedHandle::from_raw(raw_pipe).map_err(win32_error_to_ouwf)
    }

    #[allow(unsafe_code)]
    pub(super) fn connect_named_pipe_win32(handle: &OwnedHandle) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open synchronous server pipe handle.
        // 2. Thread/Token Cleanup: Synchronous overlapped=NULL call; caller retains `OwnedHandle`.
        // 3. Bounds: No buffer slices passed.
        // 4. Error Propagation: Zero return treats `ERROR_PIPE_CONNECTED` as connected and maps any other error.
        let ok = unsafe { ConnectNamedPipe(handle.as_raw(), null_mut()) };
        if ok != 0 {
            return Ok(());
        }
        let err = last_error();
        if err == ERROR_PIPE_CONNECTED {
            Ok(())
        } else {
            Err(win32_error_to_ouwf(err))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn disconnect_named_pipe_win32(handle: &OwnedHandle) {
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open server named pipe handle owned by `Win32NamedPipeServerInstance`.
        // 2. Thread/Token Cleanup: Releases server-side client session link deterministically on connection drop.
        // 3. Bounds: Single scalar HANDLE argument.
        // 4. Error Propagation: Called from Drop; best-effort disconnect before closing/reusing instance.
        let _: i32 = unsafe { DisconnectNamedPipe(handle.as_raw()) };
    }

    #[allow(unsafe_code)]
    pub(super) fn check_pipe_client_admin_win32(handle: &OwnedHandle) -> Result<bool, OuwfError> {
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is a connected server pipe handle.
        // 2. Thread/Token Cleanup: Immediately constructs `ImpersonationGuard` (`RevertToSelf` in `Drop`).
        // 3. Bounds: Single scalar HANDLE argument.
        // 4. Error Propagation: Zero return reads `GetLastError()` immediately and skips arming guard.
        let impersonated = unsafe { ImpersonateNamedPipeClient(handle.as_raw()) };
        if impersonated == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let _revert_guard = ImpersonationGuard;

        let mut raw_token = null_mut();
        // SAFETY:
        // 1. Invariants: Current thread is impersonating client; `raw_token` is initialized stack storage.
        // 2. Thread/Token Cleanup: Opened token wraps into `OwnedHandle`; `_revert_guard` reverts impersonation on scope exit.
        // 3. Bounds: Writes one HANDLE into `&mut raw_token`; `openasself = 1` opens token under service context.
        // 4. Error Propagation: Zero return immediately maps `GetLastError()` into `OuwfError`.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw_token) };
        if opened == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let token = OwnedHandle::from_raw(raw_token).map_err(win32_error_to_ouwf)?;

        let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut cb_sid: u32 = SECURITY_MAX_SID_SIZE;
        // SAFETY:
        // 1. Invariants: `sid_buf` is sized `SECURITY_MAX_SID_SIZE` with `cb_sid` initialized to exact capacity.
        // 2. Thread/Token Cleanup: Pure stack SID buffer; `token` and `_revert_guard` clean up on return.
        // 3. Bounds: Writes at most `SECURITY_MAX_SID_SIZE` bytes into `sid_buf`.
        // 4. Error Propagation: Zero return immediately maps `GetLastError()` into `OuwfError`.
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &mut cb_sid,
            )
        };
        if sid_ok == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }

        let mut is_member: i32 = 0;
        // SAFETY:
        // 1. Invariants: `token.as_raw()` is a live impersonation token; `sid_buf` holds valid Administrators SID.
        // 2. Thread/Token Cleanup: `_revert_guard` (`RevertToSelf`) and `token` (`CloseHandle`) drop on return.
        // 3. Bounds: Writes one scalar `BOOL` into `&mut is_member`.
        // 4. Error Propagation: Zero return immediately maps `GetLastError()` into `OuwfError`.
        let checked = unsafe {
            CheckTokenMembership(token.as_raw(), sid_buf.as_ptr().cast(), &mut is_member)
        };
        if checked == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }

        Ok(is_member != 0)
    }

    #[allow(unsafe_code)]
    pub(super) fn connect_pipe_client_win32(
        path_wide: &[u16],
        cfg: &NamedPipeClientConfig,
    ) -> Result<OwnedHandle, OuwfError> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(cfg.timeout_ms));

        loop {
            match open_file_raw(path_wide, GENERIC_READ | GENERIC_WRITE, 0) {
                Ok(handle) => return Ok(handle),
                Err(ERROR_PIPE_BUSY) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(win32_error_to_ouwf(ERROR_SEM_TIMEOUT));
                    }
                    let remaining_ms = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, u128::from(u32::MAX))
                        as u32;
                    // SAFETY:
                    // 1. Invariants: `path_wide` is NUL-terminated UTF-16 pipe path; `remaining_ms` >= 1.
                    // 2. Thread/Token Cleanup: Blocks strictly on pipe instance availability; no handles acquired.
                    // 3. Bounds: Path terminated by trailing 0u16; timeout is bounded `u32`.
                    // 4. Error Propagation: Zero return checks `GetLastError()`; retries only on transient busy within deadline.
                    let waited = unsafe { WaitNamedPipeW(path_wide.as_ptr(), remaining_ms) };
                    if waited == 0 {
                        let wait_err = last_error();
                        if Instant::now() >= deadline || wait_err == ERROR_SEM_TIMEOUT {
                            return Err(win32_error_to_ouwf(wait_err));
                        }
                        std::thread::sleep(Duration::from_millis(
                            cfg.retry_backoff_ms.min(u64::from(remaining_ms)),
                        ));
                    }
                }
                Err(ERROR_FILE_NOT_FOUND) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(win32_error_to_ouwf(ERROR_FILE_NOT_FOUND));
                    }
                    let sleep_ms = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(u128::from(cfg.retry_backoff_ms))
                        as u64;
                    std::thread::sleep(Duration::from_millis(sleep_ms.max(1)));
                }
                Err(err) => return Err(win32_error_to_ouwf(err)),
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn read_handle_win32(handle: &OwnedHandle, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_chunk = buf.len().min(u32::MAX as usize) as u32;
        let mut bytes_read: u32 = 0;
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open pipe handle; `buf` is valid writable memory of `max_chunk` bytes.
        // 2. Thread/Token Cleanup: Synchronous overlapped=NULL call; caller retains `OwnedHandle`.
        // 3. Bounds: `max_chunk` <= `buf.len()` and fits `u32`; returned `bytes_read` is clamped to `max_chunk as usize`.
        // 4. Error Propagation: Clean pipe EOF codes map to `Ok(0)`; all other failures return OS `io::Error`.
        let ok = unsafe {
            ReadFile(
                handle.as_raw(),
                buf.as_mut_ptr(),
                max_chunk,
                &mut bytes_read,
                null_mut(),
            )
        };
        if ok != 0 {
            return Ok((bytes_read as usize).min(max_chunk as usize));
        }
        let err = last_error();
        if matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA
        ) {
            Ok(0)
        } else {
            Err(io::Error::from_raw_os_error(err as i32))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn write_handle_win32(handle: &OwnedHandle, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_chunk = buf.len().min(u32::MAX as usize) as u32;
        let mut bytes_written: u32 = 0;
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open pipe handle; `buf` is readable for `max_chunk` bytes.
        // 2. Thread/Token Cleanup: Synchronous overlapped=NULL call; caller retains `OwnedHandle`.
        // 3. Bounds: `max_chunk` <= `buf.len()` and fits `u32`; returned `bytes_written` is clamped to `max_chunk as usize`.
        // 4. Error Propagation: Zero return immediately captures `GetLastError()` into `io::Error`.
        let ok = unsafe {
            WriteFile(
                handle.as_raw(),
                buf.as_ptr(),
                max_chunk,
                &mut bytes_written,
                null_mut(),
            )
        };
        if ok != 0 {
            Ok((bytes_written as usize).min(max_chunk as usize))
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn flush_handle_win32(handle: &OwnedHandle) -> io::Result<()> {
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open pipe handle.
        // 2. Thread/Token Cleanup: No OS resource acquisition.
        // 3. Bounds: Single scalar HANDLE parameter.
        // 4. Error Propagation: Zero return inspects `GetLastError()` immediately into `io::Error`.
        let ok = unsafe { FlushFileBuffers(handle.as_raw()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }
}

#[cfg(windows)]
use win32_impl::{
    check_pipe_client_admin_win32, connect_named_pipe_win32, connect_pipe_client_win32,
    create_named_pipe_instance_win32, disconnect_named_pipe_win32, flush_handle_win32,
    read_handle_win32, write_handle_win32,
};
