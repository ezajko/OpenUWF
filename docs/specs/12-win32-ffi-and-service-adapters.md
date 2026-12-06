# OpenUWF Technical Specification: 12 — Win32 FFI Isolation & Service/Driver Adapters

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification (`A-16a` Portable Implementation / `A-16b` Native Windows FFI Pending Toolchain)  
**Subsystems:** `crates/openuwf-win32`, `crates/openuwf-service`, `crates/openuwf-ctl`, `crates/openuwf-ui`  
**Risk Reference:** `R-03` (`A-16`)

---

## 1. Scope & Phased Verification Boundary

All user-mode business logic (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, `openuwf-ui`) MUST retain `#![forbid(unsafe_code)]` (ADR-014). Every Win32, COM, WFP, SetupAPI, VirtDisk, SCM, and `DeviceIoControl` FFI boundary is isolated inside `crates/openuwf-win32` (`#![deny(unsafe_code)]`) behind safe Rust wrapper types and platform-agnostic traits.

Because Linux CI cannot compile or link Windows OS import libraries, the `A-16` remediation is strictly partitioned:
- **Phase `A-16a` (Implemented & Tested on Linux + CI):** Platform-agnostic wire framing, IOCTL marshaling, dual-pipe access control, `OpenUwfDriverBackend`, `IpcPipeServer`, `FramedIpcTransport`, and Home/Pro SKU Update task planning — tested end-to-end against deterministic mock transports.
- **Phase `A-16b` (Requires Windows SDK / `x86_64-pc-windows-msvc` / VM):** Native `#[cfg(windows)]` FFI implementations inside `crates/openuwf-win32` (`windows-sys` + `windows-service`), compiled by CI `windows-build` and validated on a live Windows host/VM.

---

## 2. Authoritative Microsoft Learn / Windows SDK References

1. **`DeviceIoControl` (`ioapiset.h`):** https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol
2. **`CreateNamedPipeW` (`winbase.h`):** https://learn.microsoft.com/windows/win32/api/winbase/nf-createnamedpipew
3. **`ConvertStringSecurityDescriptorToSecurityDescriptorW` (`sddl.h`):** https://learn.microsoft.com/windows/win32/api/sddl/nf-sddl-convertstringsecuritydescriptortosecuritydescriptorw
4. **`ImpersonateNamedPipeClient` (`namedpipeapi.h`):** https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-impersonatenamedpipeclient
5. **`CheckTokenMembership` (`securitybaseapi.h`):** https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-checktokenmembership
6. **`CreateVirtualDisk` / `AttachVirtualDisk` (`virtdisk.h` / `VirtDisk.dll`):** https://learn.microsoft.com/windows/win32/api/virtdisk/nf-virtdisk-createvirtualdisk
7. **`FSCTL_GET_RETRIEVAL_POINTERS` (`winioctl.h`):** https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-fsctl_get_retrieval_pointers
8. **`IWbemDecoupledRegistrar::Register` (`wbemprov.h`):** https://learn.microsoft.com/windows/win32/api/wbemprov/nf-wbemprov-iwbemdecoupledregistrar-register
9. **`FwpmEngineOpen0` / `FwpmFilterAdd0` (`fwpmu.h`):** https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0
10. **`InitiateSystemShutdownExW` (`winreg.h`):** https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-initiatesystemshutdownexw

---

## 3. `OpenUwfDriverBackend` & `DriverIoctlTransport` (`A-16a`)

### 3.1 `DriverIoctlTransport` Trait
Located in `crates/openuwf-service/src/backend/driver.rs` (`#![forbid(unsafe_code)]`):

```rust
pub trait DriverIoctlTransport: Send + Sync {
    fn transact_ioctl(
        &self,
        ioctl_code: u32,
        in_buffer: &[u8],
        out_capacity: usize,
    ) -> Result<Vec<u8>, OuwfError>;
}
```

- All byte serialization/deserialization between Rust structs and `#[repr(C)]` driver wire buffers uses explicit little-endian byte slices (`to_le_bytes` / `from_le_bytes`) with exact byte-size checks — zero `unsafe` transmutes or `from_raw_parts`.
- On Windows (`A-16b`), `openuwf-win32` provides `Win32DeviceHandle` opening `ServiceConfig.driver_device_name` (default `\\.\OpenUWFControl`) via `CreateFileW` (`GENERIC_READ | GENERIC_WRITE`, `OPEN_EXISTING`) and invoking `DeviceIoControl`.

### 3.2 `IOCTL_OUWF_*` Wire Mapping Matrix

| `WriteFilterBackend` Method | Driver IOCTL(s) | Input Payload (`#[repr(C)]`) | Output Reply (`#[repr(C)]`) |
| :--- | :--- | :--- | :--- |
| `get_status()` | `IOCTL_OUWF_GET_STATUS` (`0x8000_6000`) | None (`0` bytes) | `OuwfStatusReply` (`64` bytes) |
| `get_overlay_telemetry()` | `IOCTL_OUWF_GET_OVERLAY_STATS` (`0x8000_6004`) | None (`0` bytes) | `OuwfOverlayStatsReply` (`64` bytes) |
| `set_protection(enable, immediate)` | `IOCTL_OUWF_SET_NEXT_STATE` (`0x8000_E008`) | `OuwfSetStateReq` (`16` bytes) | Optional `OuwfBasicReply` (`16` bytes) or `0` bytes |
| `thaw_for_reboots(count)` | `IOCTL_OUWF_SET_NEXT_STATE` (`0x8000_E008`) | `OuwfSetStateReq { enable_protection: if count == 0 { 1 } else { 0 }, thaw_reboots_count: count, immediate: 0 }` | Optional `OuwfBasicReply` (`16` bytes) |
| `set_overlay_thresholds(w, c)` | `IOCTL_OUWF_SET_OVERLAY_CONFIG` (`0x8000_E00C`) | `OuwfOverlayConfigReq` (`32` bytes) | Optional `OuwfBasicReply` |
| `add_passthrough_extent(drive, lba, sectors)` | `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` (`0x8000_E010`) | `OuwfExtentReq` (`32` bytes, `volume_index = drive as u32 - 'A' as u32`) | Optional `OuwfBasicReply` |
| `commit_extents(...)` / `commit_file` | `IOCTL_OUWF_COMMIT_EXTENTS` (`0x8000_E014`) | `OuwfExtentReq` (validated non-empty path; driver extent flush in `A-16b`/`R-04`) | Optional `OuwfBasicReply` |

### 3.3 Fail-Closed Response Validation Rules
1. `OuwfStatusReply`: output buffer MUST be `>= 64` bytes; `magic == OUWF_PROTOCOL_MAGIC` (`0x4F555746`) and `protocol_version == OUWF_PROTOCOL_VERSION` (`1`), else returns `Err(OuwfError::Protocol(ProtocolError::InvalidMagic / UnsupportedVersion))`.
2. `OuwfOverlayStatsReply`: output buffer MUST be `>= 64` bytes; `magic == OUWF_PROTOCOL_MAGIC`. Calculates `usage_percentage` from `tier1_ram_used_bytes` / `tier1_ram_max_bytes` (or combined capacity if Tier 2 active, clamped `[0.0, 100.0]`, safe against zero denominator).
3. `OuwfBasicReply`: when `out_buf.len() >= 16`, verifies `magic == OUWF_PROTOCOL_MAGIC`; if `status_code != 0`, returns `Err(OuwfError::OverlayExhausted)` for `STATUS_DISK_FULL` (`0xC000007F`), or `Err(OuwfError::IoctlFailed { status: status_code })`.
4. `protect_volume` / `unprotect_volume` validate uppercase ASCII `A..=Z` (`OuwfError::InvalidVolume`), track per-volume bitmask bits (`0..26`) and synchronize persisted volume protection flags via `OuwfStatusReply.protected_volume_mask` (`bit i => ('A' + i)`).
5. `set_overlay_thresholds(warning, critical)` rejects `warning == 0 || warning >= critical || critical > 100` (`OuwfError::Config(ConfigError::InvalidValue(...))`) before sending `IOCTL_OUWF_SET_OVERLAY_CONFIG`.
6. Empty `path` in `commit_file`, `commit_file_deletion`, `add_exclusion`, or `remove_exclusion` fails immediately with `Err(OuwfError::IoctlFailed { status: 0xC000000D })`.

---

## 4. Named Pipe Server & Dual-Endpoint IPC Framing (`A-16a`)

### 4.1 Endpoint Roles & Security Descriptors
Located in `crates/openuwf-service/src/ipc_server.rs`:

| Endpoint Role | Default Pipe Path | Windows SDDL (`A-16b`) | Allowed Requests |
| :--- | :--- | :--- | :--- |
| `IpcEndpointRole::Admin` | `ServiceConfig.pipe_name` (`\\.\pipe\OpenUWF_IPC`) | `D:(A;;GA;;;SY)(A;;GA;;;BA)` (`SYSTEM` + `BUILTIN\Administrators`) | All `IpcRequest` variants (subject to `IpcDispatcher::dispatch_with_elevation`) |
| `IpcEndpointRole::Telemetry` | `ServiceConfig.telemetry_pipe_name` (`\\.\pipe\OpenUWF_Telemetry`) | `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)` (`Authenticated Users` duplex telemetry) | Strictly **non-privileged** queries (`!req.is_privileged()`) — `GetStatus`, `GetOverlayTelemetry`, `QueryLockdownStatus`, `CheckPreFlight`, `RequestAuthChallenge`, `AuthResponse`, `BreakGlassLockdown` |

**Fail-Closed Telemetry Pipe Rule:** Any request received on `IpcEndpointRole::Telemetry` where `request.is_privileged() == true` (including `WithSession` wrapping a privileged inner request) MUST be rejected immediately at `IpcPipeServer` with `IpcResponse::Error { code: 5, message: "Privileged operation denied on telemetry pipe" }` (`ERROR_ACCESS_DENIED`) before reaching `IpcDispatcher` state-mutating paths.

### 4.2 Wire Session State Machine (`PipeStream` + `IpcPipeServer`)
1. Read fixed 16-byte `IpcHeader` (`OUWF_IPC_FRAME_HEADER_SIZE`). Clean EOF before reading byte `0` closes the connection gracefully (`Ok(false)`). Partial header EOF returns `ProtocolError::Deserialization`.
2. Decode header with `decode_header()`, enforce `header.message_type == IpcMessageType::Request as u16`, and reject `header.payload_len > max_frame_size_bytes` (`ProtocolError::PayloadTooLarge`) **before** allocating payload buffer.
3. Read exact `payload_len` bytes, deserialize `IpcRequest` via `decode_payload(&header, &payload)` (rejecting trailing unparsed bytes).
4. Evaluate `IpcEndpointRole` allowlist and dispatch through `IpcDispatcher::dispatch_with_elevation(&request, is_elevated_admin)`. If dispatch returns `Err(e)`, map cleanly into an `IpcResponse::Error { code, message }` frame (using stable Windows/NT-aligned numeric codes: `5` for `AuthenticationFailed`, `1219` / `0xC0000234` for `AccountLockedOut`, etc.) so the client always receives a well-formed correlated response!
5. Encode `IpcResponse` with `encode_frame(IpcMessageType::Response, header.sequence_id, &resp)`, write all bytes, and flush.

### 4.3 Client Transport Separation (`openuwf-ctl`)
`crates/openuwf-ctl/src/transport.rs` extracts `transact_over_stream<S: Read + Write>(stream: &mut S, seq_id: u32, request: &IpcRequest) -> Result<IpcResponse, OuwfError>` so the exact frame write -> flush -> header decode -> `validate_response_header` -> payload decode contract is runnable and fuzz/edge-tested on Linux as well as inside `NamedPipeTransport::transact` on Windows (`A-16b` swaps `OpenOptions` for `WaitNamedPipeW` + `timeout_secs` retry loop in `openuwf-win32`).

---

## 5. System Update Containment (`WaaSMedicSvc` & Scheduled Tasks) (`A-16a`)

1. `crates/openuwf-service/src/lockdown/update.rs` exposes:
   - `SERVICE_WAASMEDICSVC = "WaaSMedicSvc"`
   - `TASK_UPDATE_ORCHESTRATOR = r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"`
   - `TASK_WAASMEDIC_WORK = r"\Microsoft\Windows\WaaSMedic\PerformRemediation"`
2. `UpdateContainmentStatus` adds `#[serde(default)] pub suppressed_tasks: Vec<String>` so existing serialization and 4-service default compatibility (`wuauserv`, `UsoSvc`, `BITS`, `DoSvc`) are preserved while `WindowsUpdateController::with_home_sku_hardening()` opts in `WaaSMedicSvc` and scheduled task suppression (`UpdateOrchestrator` + `WaaSMedic`) for Windows Pro/Home SKUs.

---

## 6. Native `crates/openuwf-win32` Module Layout & `// SAFETY:` Contract (`A-16b`)

Every `#[cfg(windows)]` `unsafe` block in `crates/openuwf-win32` MUST include the standard 4-point justification:
1. **Invariants:** Non-null validated `HANDLE`, NUL-terminated UTF-16 `PCWSTR` buffer lifetime, struct alignment/byte size.
2. **Thread/Token Cleanup:** `RevertToSelf()` paired unconditionally with `ImpersonateNamedPipeClient`, `LocalFree` paired with `ConvertStringSecurityDescriptorToSecurityDescriptorW`, RAII `Drop` calling `CloseHandle` / `FwpmEngineClose0` / `CoUninitialize`.
3. **Bounds:** Explicit `u32` buffer capacity and returned `bytes_returned` clamping before slicing.
4. **Error Propagation:** Immediate `GetLastError()` / `HRESULT` check mapped to `OuwfError` without ignoring partial writes or silent failures.

Target `openuwf-win32` modules for `A-16b` Windows CI completion:
- `power.rs`: `SetThreadExecutionState` + `InitiateSystemShutdownExW`
- `ioctl.rs`: `Win32DeviceHandle` (`CreateFileW` + `DeviceIoControl`) + `FsctlRetrievalPointers` (`FSCTL_GET_RETRIEVAL_POINTERS`)
- `pipe.rs`: `Win32NamedPipeServer` (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateNamedPipeW`, `ConnectNamedPipe`, `ImpersonateNamedPipeClient`, `CheckTokenMembership(WinBuiltinAdministratorsSid)`, `RevertToSelf`) + `Win32NamedPipeClient` (`WaitNamedPipeW` honoring `timeout_secs`)
- `vhd.rs`: `VirtDisk.dll` wrapper (`CreateVirtualDisk`, `OpenVirtualDisk`, `AttachVirtualDisk`, `DetachVirtualDisk`) backing `Win32ThawSpaceManager`
- `wmi.rs`: `IWbemDecoupledRegistrar` COM registration (`CoInitializeEx`, `CoCreateInstance(CLSID_WbemDecoupledRegistrar)`, `Register` / `UnRegister`) forwarding into `OpenUwfWmiDispatcher`
- `lockdown.rs`: `FwpmEngineOpen0` / `FwpmFilterAdd0` (WFP), `CM_Disable_DevNode` / `SetDisplayConfig` (PnP & monitors), `TerminateProcess` / `__cpuid`, `OpenSCManagerW` / `ChangeServiceConfigW` / `RegSetValueExW`, `SetWindowsHookExW(WH_KEYBOARD_LL)` + `EmptyClipboard` + `SetWindowDisplayAffinity`
- `scm.rs`: `windows-service` SCM dispatcher + `Ctrl+C` console control handler (`SetConsoleCtrlHandler`)

### 6.1 `A-16b.1` Contract: `power.rs`, `ioctl.rs`, and Service Adapters

1. **Crate Dependencies (`crates/openuwf-win32/Cargo.toml`):**
   - Depends on `openuwf-protocol` for `OuwfError`, `ConfigError`, and `ProtocolError`.
   - Depends on `[target.'cfg(windows)'.dependencies] windows-sys = "0.61.2"` enabling features: `Win32_Foundation`, `Win32_Security`, `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl`, `Win32_System_Power`, `Win32_System_Shutdown`, `Win32_System_Threading`.
2. **Shared Pure Rust Helpers (`crates/openuwf-win32/src/lib.rs`):**
   - `STATUS_NOT_SUPPORTED: u32 = 0xC00000BB`.
   - `encode_utf16_null_terminated(input: &str) -> Result<Vec<u16>, OuwfError>`: rejects any interior `'\0'` code unit (`OuwfError::Config(ConfigError::InvalidValue(...))`) and appends trailing `0u16`.
   - `map_win32_error_to_ntstatus(win32_error: u32) -> u32`: deterministic Win32-to-NTSTATUS mapping (`2 | 3 -> 0xC0000034`, `5 -> 0xC0000022`, `50 -> 0xC00000BB`, `87 -> 0xC000000D`, `122 | 234 -> 0xC0000023`, `1300 | 1314 -> 0xC0000061`, fallback `0xC007_0000 | (win32_error & 0xFFFF)`).
3. **`power.rs` (`SetThreadExecutionState` & `InitiateSystemShutdownExW`):**
   - Constants: `DEFAULT_SHUTDOWN_TIMEOUT_SECS = 15`, `MAX_SHUTDOWN_TIMEOUT_SECS = 86_400`, `MAX_SHUTDOWN_MESSAGE_CHARS = 512`, `SHUTDOWN_REASON_PLANNED_APPLICATION_MAINTENANCE = 0x8004_0001`.
   - `ShutdownConfig { message, timeout_secs, force_close_apps, reboot_after_shutdown, reason_flags }` implements `Default` and `validate(&self) -> Result<(), OuwfError>` (rejecting empty/whitespace messages, interior NULs, messages exceeding `MAX_SHUTDOWN_MESSAGE_CHARS`, and `timeout_secs > MAX_SHUTDOWN_TIMEOUT_SECS`).
   - `set_thread_execution_state(flags: u32) -> u32`: binds `SetThreadExecutionState(flags)` on `#[cfg(windows)]`; safe no-op returning `flags` on non-Windows.
   - `initiate_system_shutdown(cfg: &ShutdownConfig) -> Result<(), OuwfError>`: validates `cfg` and encodes `cfg.message` before platform branching. On `#[cfg(windows)]`, acquires an RAII `ProcessTokenGuard` (`OpenProcessToken` + `LookupPrivilegeValueW(SE_SHUTDOWN_NAME)` + `AdjustTokenPrivileges` verified with `GetLastError() == 0`), drops the token guard via `CloseHandle`, and invokes `InitiateSystemShutdownExW`. On `#[cfg(not(windows))]`, returns `Err(OuwfError::IoctlFailed { status: STATUS_NOT_SUPPORTED })`.
4. **`ioctl.rs` (`Win32DeviceHandle` & `FsctlRetrievalPointers`):**
   - Constants: `DEFAULT_DEVICE_PATH = r"\\.\OpenUWFControl"`, `DEFAULT_MAX_IOCTL_IN_BYTES = 16 * 1024 * 1024`, `DEFAULT_MAX_IOCTL_OUT_BYTES = 16 * 1024 * 1024`, `DEFAULT_RETRIEVAL_INITIAL_CAPACITY_BYTES = 4096`, `DEFAULT_RETRIEVAL_MAX_EXTENTS = 65_536`, `DEFAULT_RETRIEVAL_GROWTH_RETRIES = 8`.
   - `IoctlDeviceConfig { device_path, max_in_bytes, max_out_bytes }` (`Default`, `validate()`): requires `device_path` to start with `\\.\` or `\\?\` with non-empty suffix and no interior NUL, and non-zero `max_in_bytes` / `max_out_bytes`.
   - `Win32DeviceHandle` (`Send + Sync` serialized internally via `Mutex`, RAII `Drop` closing `HANDLE`): `open`, `open_path`, `config`, and `transact_ioctl(ioctl_code, in_buffer, out_capacity)`. Validates buffer sizes against `max_in_bytes` / `max_out_bytes`, requires `DeviceIoControl` `bytes_returned <= out_buf.len() as u32`, truncates returned vector to exact `bytes_returned`, and returns `OuwfError::IoctlFailed { status: STATUS_NOT_SUPPORTED }` on non-Windows.
   - `RetrievalPointersConfig { initial_buffer_bytes, max_buffer_bytes, max_extents, max_growth_retries, volume_sector_offset }` (`Default`, `validate()`).
   - Pure cross-platform parser `parse_retrieval_pointers_buffer(bytes: &[u8], max_extents: usize) -> Result<Vec<FileClusterExtent>, OuwfError>` matching Windows C ABI `RETRIEVAL_POINTERS_BUFFER` (`ExtentCount: u32`, 4-byte alignment padding, `StartingVcn: i64`, followed by `ExtentCount` pairs `{ NextVcn: i64, Lcn: i64 }`), rejecting truncated payloads, `extent_count > max_extents`, or non-monotonic `NextVcn <= prev_vcn`.
   - Pure converter `cluster_extents_to_lba_extents(extents, sectors_per_cluster, volume_sector_offset) -> Result<Vec<FileLbaExtent>, OuwfError>` rejecting `sectors_per_cluster == 0`, sparse/negative `Lcn < 0`, and checked arithmetic overflow.
   - `FsctlRetrievalPointers::query_cluster_extents` & `FsctlRetrievalPointers::query_lba_extents` issue `FSCTL_GET_RETRIEVAL_POINTERS` (handling `ERROR_MORE_DATA` growth and multi-chunk VCN continuation) and `GetDiskFreeSpaceW` on Windows, and return `STATUS_NOT_SUPPORTED` on non-Windows.
5. **Safe Service Adapters (`crates/openuwf-service`, `#![forbid(unsafe_code)]`):**
   - `Win32DriverIoctlTransport` (`backend/driver.rs`) implements `DriverIoctlTransport` over lazily opened `Win32DeviceHandle` configured from `ServiceConfig`, and `OpenUwfService::new_win32_driver(config)` wires it explicitly while preserving the existing `OpenUwfService::new_with_backend(..., ServiceBackendKind::Driver, None)` error contract.
   - `OverlayWatchdog::trigger_critical_reboot(&self, message: Option<&str>, force_close_apps: bool) -> Result<(), OuwfError>` (`watchdog.rs`) builds `ShutdownConfig` from `WatchdogConfig::reboot_countdown_seconds` and delegates to `openuwf_win32::initiate_system_shutdown`.
   - `Win32ThawSpaceManager::query_file_lba_extents` (`thaw_space.rs`) delegates to `FsctlRetrievalPointers::query_lba_extents` and maps `FileLbaExtent` to `ThawSpaceExtent`.

### 6.2 `A-16b.2` Contract: `pipe.rs` (SDDL Named Pipes, Client Impersonation & CLI Transport)

1. **Additional `windows-sys 0.61.2` Features (`crates/openuwf-win32/Cargo.toml`):**
   - Enable `Win32_Security_Authorization` and `Win32_System_Pipes` alongside the `A-16b.1` feature set.
   - `crates/openuwf-ctl/Cargo.toml` adds `[target.'cfg(windows)'.dependencies] openuwf-win32 = { path = "../openuwf-win32" }` while preserving `#![forbid(unsafe_code)]`.
2. **Named Constants & Configuration (`crates/openuwf-win32/src/pipe.rs`):**
   - `DEFAULT_ADMIN_PIPE_PATH = r"\\.\pipe\OpenUWF_IPC"`, `DEFAULT_TELEMETRY_PIPE_PATH = r"\\.\pipe\OpenUWF_Telemetry"`.
   - `DEFAULT_ADMIN_PIPE_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)"` (SYSTEM & Builtin Administrators full control).
   - `DEFAULT_TELEMETRY_PIPE_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"` (Authenticated Users read/write for unprivileged telemetry polling while `IpcPipeServer` rejects any `is_privileged()` request).
   - `DEFAULT_PIPE_MAX_INSTANCES = 16`, `MAX_PIPE_INSTANCES = 255` (`PIPE_UNLIMITED_INSTANCES`), `DEFAULT_PIPE_BUFFER_BYTES = 65_536`, `DEFAULT_PIPE_TIMEOUT_MS = 5_000`, `DEFAULT_PIPE_CONNECT_RETRY_MS = 50`.
   - `NamedPipeServerConfig { pipe_path, sddl, max_instances, out_buffer_bytes, in_buffer_bytes, default_timeout_ms, reject_remote_clients }`: provides `Default` (`admin_default()`), `telemetry_default()`, `for_endpoint(service, is_admin_endpoint)`, and `validate()` (requiring `\\.\pipe\` prefix + non-empty suffix + no interior NUL, non-empty NUL-free `sddl`, `1..=MAX_PIPE_INSTANCES`, non-zero buffer sizes and timeout).
   - `NamedPipeClientConfig { pipe_path, timeout_ms, retry_backoff_ms }`: provides `Default` and `validate()` (requiring `\\.\pipe\` prefix + non-empty suffix + no interior NUL, non-zero `timeout_ms` and `retry_backoff_ms`).
3. **Server Listener, RAII SDDL/Connection & Admin Impersonation (`Win32NamedPipeListener`, `Win32NamedPipeServerInstance`, `Win32NamedPipeConnection`):**
   - `Win32NamedPipeListener::create_instance(&self)` validates config, converts `sddl` via `ConvertStringSecurityDescriptorToSecurityDescriptorW(SDDL_REVISION_1)` into an RAII `LocalSecurityDescriptor` (calling `LocalFree` unconditionally on `Drop`), creates the duplex byte-mode server instance via `CreateNamedPipeW(PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS)`, and returns `Err(STATUS_NOT_SUPPORTED)` on non-Windows.
   - `Win32NamedPipeServerInstance::accept(&self)` blocks on `ConnectNamedPipe` (treating `ERROR_PIPE_CONNECTED` as connected) and returns `Win32NamedPipeConnection<'_>` implementing `std::io::Read + std::io::Write` (mapping `ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA` reads to clean `Ok(0)` EOF) and calling `FlushFileBuffers` + `DisconnectNamedPipe` in `Drop`.
   - `Win32NamedPipeConnection::is_client_elevated_admin(&self) -> Result<bool, OuwfError>` invokes `ImpersonateNamedPipeClient`, immediately arms an RAII `ImpersonationGuard` calling `RevertToSelf()` unconditionally on `Drop`, opens the thread token via `OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE)` into `OwnedHandle`, builds `WinBuiltinAdministratorsSid` via `CreateWellKnownSid`, and checks `CheckTokenMembership` (`Ok(is_member != 0)`). **Win32 Prerequisite:** Microsoft `ImpersonateNamedPipeClient` impersonates the security context of the *last message read from the pipe* and fails with `ERROR_CANNOT_IMPERSONATE` (`1368` / `0xC0070558`) if invoked immediately after `ConnectNamedPipe` before at least one `ReadFile` has completed; callers MUST read at least the initial request bytes prior to invoking `is_client_elevated_admin()`.
4. **Client Transport (`Win32NamedPipeClient`):**
   - `Win32NamedPipeClient::connect(&config)` validates config and loops up to `timeout_ms` using `CreateFileW(GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING)` paired with `WaitNamedPipeW` on `ERROR_PIPE_BUSY` and `retry_backoff_ms` backoff on transient `ERROR_FILE_NOT_FOUND`; implements `std::io::Read + std::io::Write`; returns `Err(STATUS_NOT_SUPPORTED)` on non-Windows.
5. **Service & CLI Safe Wiring (`#![forbid(unsafe_code)]`):**
   - `IpcPipeServer::new_win32_listener(&self, service: &ServiceConfig)` constructs `Win32NamedPipeListener` matching `IpcEndpointRole`.
   - `IpcPipeServer::serve_connection_with_elevation<S, F>(&self, stream: &mut S, resolve_elevation: F)` reads and decodes the first IPC request frame **before** invoking `resolve_elevation(stream)` once for the connection (and skips invoking `resolve_elevation` on immediate clean EOF), then dispatches sequential frames until EOF.
   - `IpcPipeServer::serve_win32_connection(&self, instance: &Win32NamedPipeServerInstance)` accepts one client and delegates to `serve_connection_with_elevation`, calling `conn.is_client_elevated_admin()` only after the first frame read completes for `IpcEndpointRole::Admin` (and returning `Ok(false)` for `IpcEndpointRole::Telemetry`).
   - `openuwf-ctl::transport::NamedPipeTransport::transact` on `#[cfg(windows)]` replaces bare `std::fs::OpenOptions` with `Win32NamedPipeClient::connect` using `timeout_secs_to_ms(self.timeout_secs)` -> `transact_over_stream`.

### 6.3 `A-16b.3` Contract: `vhd.rs` (`VirtDisk.dll`) and `Win32ThawSpaceManager`

1. **Additional `windows-sys 0.61.2` Feature (`crates/openuwf-win32/Cargo.toml`):**
   - Enable `Win32_Storage_Vhd` (`CreateVirtualDisk`, `OpenVirtualDisk`, `AttachVirtualDisk`, `DetachVirtualDisk`, `GetVirtualDiskPhysicalPath`).
   - Also map Win32 `ERROR_FILE_EXISTS` (`80 -> 0xC000_0035`, `STATUS_OBJECT_NAME_COLLISION`) cleanly in `map_win32_error_to_ntstatus`.
2. **Named Constants & Validated Config (`crates/openuwf-win32/src/vhd.rs`):**
   - `DEFAULT_VHD_SECTOR_SIZE_BYTES = 512`, `DEFAULT_VHD_BLOCK_SIZE_BYTES = 0`, `DEFAULT_VHD_MIN_SIZE_MB = 64`, `DEFAULT_VHD_MAX_SIZE_MB = 16 * 1024 * 1024`, `DEFAULT_VHD_PHYSICAL_PATH_CHARS = 512`, `BYTES_PER_MIB = 1024 * 1024`.
   - `VirtualDiskConfig { vhdx_path, size_mb, block_size_bytes, sector_size_bytes, full_physical_allocation, permanent_lifetime, rw_depth, max_physical_path_chars }` implements `Default`, `from_thaw_space(&ThawSpaceConfig)` (expanding env vars via `expand_system_path`), `validate()`, and `maximum_size_bytes()`.
   - `validate()` requires non-empty NUL-free `vhdx_path` ending in `.vhdx` (case-insensitive), `size_mb` within `DEFAULT_VHD_MIN_SIZE_MB..=DEFAULT_VHD_MAX_SIZE_MB`, `sector_size_bytes` in `{0, 512, 4096}`, `rw_depth > 0`, and `max_physical_path_chars >= 16`.
3. **Pure UTF-16 Response Parser & RAII Virtual Disk Handle (`VirtualDiskHandle`):**
   - `parse_utf16_path_buffer(units: &[u16], byte_len: usize) -> Result<String, OuwfError>`: validates even `byte_len`, `byte_len <= units.len() * 2`, strips trailing NUL(s), rejects empty or interior-NUL paths, and decodes UTF-16 strictly.
   - `VirtualDiskHandle` (`Send + Sync` via `Mutex<OwnedHandle>`, RAII `CloseHandle` on `Drop`):
     - `create_fixed(&VirtualDiskConfig)`: invokes `CreateVirtualDisk(VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT, CREATE_VIRTUAL_DISK_VERSION_1, CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION)` (unless `full_physical_allocation == false`).
     - `open(&VirtualDiskConfig)`: invokes `OpenVirtualDisk(VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, OPEN_VIRTUAL_DISK_VERSION_1, OPEN_VIRTUAL_DISK_FLAG_NONE)`.
     - `attach(&self, &VirtualDiskConfig)`: invokes `AttachVirtualDisk(ATTACH_VIRTUAL_DISK_VERSION_1, ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME)` when `permanent_lifetime == true`.
     - `detach(&self)`: invokes `DetachVirtualDisk(DETACH_VIRTUAL_DISK_FLAG_NONE)`.
     - `physical_path(&self, max_chars)`: invokes `GetVirtualDiskPhysicalPath` and decodes via `parse_utf16_path_buffer`.
     - Returns `Err(OuwfError::IoctlFailed { status: STATUS_NOT_SUPPORTED })` on non-Windows.
4. **Safe `Win32ThawSpaceManager` Implementation (`crates/openuwf-service/src/thaw_space.rs`, `#![forbid(unsafe_code)]`):**
   - `provision`: returns `Ok(())` if disabled; otherwise ensures parent dir exists, invokes `VirtualDiskHandle::create_fixed` (treating existing `.vhdx` / `STATUS_OBJECT_NAME_COLLISION` idempotently by verifying `VirtualDiskHandle::open`).
   - `attach`: returns `Ok(Vec::new())` if disabled; opens `.vhdx`, invokes `attach`, and resolves physical host extents via `Win32ThawSpaceManager::query_file_lba_extents` (`FSCTL_GET_RETRIEVAL_POINTERS`).
   - `detach`: returns `Ok(())` if disabled; opens `.vhdx` and invokes `detach`.
   - `status`: returns `Disabled` if disabled, `Unprovisioned` if `.vhdx` does not exist on disk, `Attached` on Windows when `VirtualDiskHandle::open` + `physical_path` succeeds, and `Detached` otherwise.

### 6.4 `A-16b.4` Contract: `wmi.rs` (`IWbemDecoupledRegistrar` COM Provider Bridge)

1. **Additional `windows-sys 0.61.2` Features (`crates/openuwf-win32/Cargo.toml`):**
   - Enable `Win32_System_Com`, `Win32_System_Ole`, `Win32_System_Variant`, and `Win32_System_Wmi`.
   - Extract shared `handle::is_current_thread_token_admin() -> Result<bool, u32>` so both `pipe.rs` and `wmi.rs` (`CoImpersonateClient` + `CoRevertToSelf` guard) share one `OpenThreadToken` + `CreateWellKnownSid(WinBuiltinAdministratorsSid)` + `CheckTokenMembership` implementation.
2. **Named Constants, Config & Safe Data Bridge (`crates/openuwf-win32/src/wmi.rs`):**
   - `DEFAULT_WMI_NAMESPACE = r"root\openuwf"`, `DEFAULT_WMI_PROVIDER_NAME = "OpenUwfWmiProvider"`, `DEFAULT_WMI_MAX_ARRAY_ITEMS = 4096`.
   - `WmiProviderConfig { namespace, provider_name, max_array_items }`: `Default`, `from_service_config(&ServiceConfig)`, `validate()`.
   - `WmiVariantValue` (`String`, `Bool`, `U32`, `U64`, `StringArray`), `WmiObjectPayload { class_name, properties }`, `WmiInvokeResult { return_value, out_params }`, and safe `WmiProviderHandler` trait (`enumerate_instances`, `get_instance`, `execute_method`).
   - Pure cross-platform WMI object-path parser `parse_wmi_object_path(path: &str) -> Result<(String, String), OuwfError>` stripping optional `\\host\namespace:` prefixes, parsing `Class`, `Class=@`, `Class.Id="Singleton"`, and composite keys (`Class.CurrentSession=true,DriveLetter="C:"`).
3. **COM VTables, Lifetime & Security (`Win32WmiRegistrar`):**
   - Uses verified Windows SDK IIDs (`IID_IWbemDecoupledRegistrar = 1005cbcf-e64f-4646-bcd3-3a089d8a84b4`, `IID_IWbemProviderInit = 1be41572-91dd-11d1-aeb2-00c04fb68820`, `IID_IWbemProviderInitSink = 1be41571-91dd-11d1-aeb2-00c04fb68820`, `IID_IWbemServices = 9556dc99-828c-11cf-a37e-00aa003240c7`, `IID_IWbemObjectSink = 7c857801-7381-11cf-884d-00aa004b2e24`, `IID_IWbemClassObject = dc12a681-737f-11cf-884d-00aa004b2e24`) and SDK `#[repr(C)]` vtables matching `wbemcli.h` / `wbemprov.h`.
   - `Win32WmiRegistrar::register(&cfg, handler)`: initializes MTA COM (`CoInitializeEx(COINIT_MULTITHREADED)` with RAII `CoUninitialize` guard only when `S_OK`/`S_FALSE`), instantiates `WbemDecoupledRegistrar` via `CoCreateInstance(..., CLSCTX_INPROC_SERVER, ...)`, registers `"OpenUwfWmiProvider"` under `cfg.namespace`, handles `IWbemProviderInit::Initialize` (`pInitSink->SetStatus(WBEM_S_INITIALIZED, 0)`), dispatches `CreateInstanceEnumAsync`, `GetObjectAsync`, and `ExecMethodAsync` inside `std::panic::catch_unwind` boundaries (preventing UB unwinds across COM), enforces `CoImpersonateClient()` + RAII `CoRevertToSelf()` + `WinBuiltinAdministratorsSid` on `ExecMethodAsync`, and calls `UnRegister()` + releases interfaces on `Drop` / `unregister()`.
   - Returns `Err(OuwfError::IoctlFailed { status: STATUS_NOT_SUPPORTED })` on non-Windows.
4. **Safe Service Adapter (`crates/openuwf-service/src/wmi/mod.rs`, `#![forbid(unsafe_code)]`):**
   - `impl openuwf_win32::WmiProviderHandler for OpenUwfWmiDispatcher` converts `WmiInstance`, `WmiValue`, and `WmiMethodResult` cleanly, and `register_win32_provider(dispatcher, service_cfg)` delegates registration to `Win32WmiRegistrar`.

### 6.5 `A-16b.5` Contract: `lockdown.rs` (WFP, PnP/Display, Process/CPUID, SCM/Registry & Desktop/Hook Shims)

1. **Additional `windows-sys 0.61.2` Features (`crates/openuwf-win32/Cargo.toml`):**
   - Enable `Win32_Devices_DeviceAndDriverInstallation`, `Win32_Devices_Display`, `Win32_NetworkManagement_WindowsFilteringPlatform`, `Win32_System_DataExchange`, `Win32_System_Registry`, `Win32_System_Rpc`, `Win32_System_Services`, `Win32_UI_Input_KeyboardAndMouse`, and `Win32_UI_WindowsAndMessaging`.
   - `crates/openuwf-ui/Cargo.toml` adds `[target.'cfg(windows)'.dependencies] openuwf-win32 = { path = "../openuwf-win32" }` while preserving `#![forbid(unsafe_code)]`.
2. **Named Constants & Lockdown Sub-Modules (`crates/openuwf-win32/src/lockdown.rs`):**
   - **WFP Dynamic Session & Filter Management:**
     - `DEFAULT_WFP_SESSION_NAME = "OpenUWF Containment Session"`, `DEFAULT_WFP_FILTER_WEIGHT: u8 = 8`.
     - `WfpFilterAction { Block, Permit }`, `WfpFilterSpec { name, layer_v6, action, remote_ipv4_cidr, remote_ipv6_cidr, protocol, weight }` (`validate()` rejects empty/NUL `name`, contradictory IPv4/IPv6 flags, IPv6 prefix `> 128`).
     - `WfpSessionHandle::open_dynamic(&session_name)` (`FwpmEngineOpen0` with `FWPM_SESSION_FLAG_DYNAMIC` + RAII `FwpmEngineClose0` on `Drop`), `add_filter(&WfpFilterSpec) -> Result<u64, OuwfError>` (`FwpmFilterAdd0`), `remove_filter(filter_id)` (`FwpmFilterDeleteById0`).
   - **PnP Device & Single-Display Enforcement:**
     - `set_pnp_device_enabled(device_instance_id, enabled)` (`CM_Locate_DevNodeW` + `CM_Disable_DevNode` / `CM_Enable_DevNode` rejecting empty/NUL IDs).
     - `enforce_internal_single_display()` (`SetDisplayConfig(0, NULL, 0, NULL, SDC_APPLY | SDC_TOPOLOGY_INTERNAL)`).
   - **Process Termination & Hypervisor CPUID Detection:**
     - `DEFAULT_TERMINATION_EXIT_CODE = 1`, `SYSTEM_IDLE_PID = 0`, `SYSTEM_KERNEL_PID = 4`.
     - `terminate_process_by_pid(pid, exit_code)`: rejects PID `0` and `4` (`ConfigError::InvalidValue`), opens `OpenProcess(PROCESS_TERMINATE, 0, pid)` in `OwnedHandle`, calls `TerminateProcess`.
     - `HypervisorInfo { hypervisor_present: bool, vendor_id: String }`, pure parser `parse_cpuid_hypervisor_leaf(leaf1_ecx, leaf4000_0000)`, and `detect_hypervisor_cpuid()` (using `core::arch::x86_64::__cpuid` on `x86_64`, returning non-present safely elsewhere).
   - **SCM Services & HKLM Policy Registry:**
     - `DEFAULT_SERVICE_DISABLED_START_TYPE = 4` (`SERVICE_DISABLED`), `DEFAULT_SERVICE_RESTORE_START_TYPE = 3` (`SERVICE_DEMAND_START`).
     - `set_service_start_type(service_name, disabled)` (`OpenSCManagerW` + `OpenServiceW` wrapped in RAII `CloseServiceHandle` guards + `ChangeServiceConfigW`).
     - `set_hklm_dword_value(subkey, value_name, data)` & `delete_hklm_value(subkey, value_name)` (`RegCreateKeyExW` / `RegOpenKeyExW` wrapped in RAII `RegCloseKey` guards + `RegSetValueExW(REG_DWORD)` / `RegDeleteValueW`).
   - **Desktop Clipboard, Display Affinity & Low-Level Keyboard Hook:**
     - `DEFAULT_DISPLAY_AFFINITY_NONE = 0`, `DEFAULT_DISPLAY_AFFINITY_MONITOR = 1`, `DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE = 17` (`WDA_EXCLUDEFROMCAPTURE`).
     - `clear_win32_clipboard()` (`OpenClipboard` + unconditional RAII `CloseClipboard` guard + `EmptyClipboard`).
     - `set_window_display_affinity(hwnd_raw, affinity)` (`SetWindowDisplayAffinity`, rejecting null `hwnd_raw == 0` or unsupported affinity value).
     - Pure keystroke classifier `should_suppress_ll_keystroke(vk_code, alt_down, ctrl_down, shift_down, win_down)` + RAII `LowLevelKeyboardHookGuard::install(suppress_flag)` (`SetWindowsHookExW(WH_KEYBOARD_LL)` + `UnhookWindowsHookEx` on `Drop`).
   - Every OS-mutating call above returns `Err(OuwfError::IoctlFailed { status: STATUS_NOT_SUPPORTED })` on non-Windows while validating inputs deterministically upfront.
3. **Safe `openuwf-service` & `openuwf-ui` Hooks (`#![forbid(unsafe_code)]`):**
   - `WfpNetworkContainmentEngine::install_live_wfp_rules(&self)` / `clear_live_wfp_rules(&self)` (`wfp.rs`).
   - `PnpPeripheralControlEngine::enforce_live_device_block` & `enforce_live_single_display` (`peripheral.rs`).
   - `ProcessSentinel::terminate_live_pid` & `detect_live_hypervisor` (`process.rs`).
   - `WindowsUpdateController::enforce_live_update_containment` & `restore_live_update_containment` (`update.rs`).
   - `Win32DesktopShellEngine::enforce_live_clipboard_clear` & `apply_window_display_affinity` (`desktop.rs`).
   - `ApplicationWindow` (`openuwf-ui/src/window.rs`) invokes `openuwf_win32::set_window_display_affinity(hwnd.ptr() as usize, DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE)` on `#[cfg(windows)]` `wm_create` when capture exclusion is active.

### 6.6 `A-16b.6` Contract: `scm.rs` (`windows-service` SCM Dispatcher & Console Control Handler)

1. **Dependency & Safety Isolation (`crates/openuwf-win32/Cargo.toml`, `crates/openuwf-service/Cargo.toml`):**
   - Move `[target.'cfg(windows)'.dependencies] windows-service = "0.8"` from `openuwf-service` into `openuwf-win32`, and enable `Win32_System_Console` on `windows-sys = "0.61.2"` inside `openuwf-win32`.
   - `define_windows_service!` expansion (which emits an internal `unsafe` block inside `windows-service`) and `SetConsoleCtrlHandler` FFI live strictly in `crates/openuwf-win32/src/scm.rs` (`#![deny(unsafe_code)]`), keeping `crates/openuwf-service/src/main.rs` on `#![forbid(unsafe_code)]`.
2. **Constants & Configuration (`crates/openuwf-win32/src/scm.rs`):**
   - `DEFAULT_SERVICE_NAME = "OpenUWFService"`, `DEFAULT_SCM_START_WAIT_HINT_MS = 5_000`, `DEFAULT_SCM_STOP_WAIT_HINT_MS = 10_000`, `DEFAULT_SHUTDOWN_POLL_MS = 100`.
   - `ScmServiceConfig { service_name, start_wait_hint_ms, stop_wait_hint_ms, shutdown_poll_ms }`: `Default` and `validate()` (requiring non-empty NUL-free `service_name`, `wait_hint_ms` fitting in `u32`, and non-zero `shutdown_poll_ms`).
3. **Console Control Guard, Stop Waiter & SCM Lifecycle:**
   - `is_stop_console_ctrl_event(ctrl_type: u32) -> bool`: pure classifier returning `true` for `CTRL_C_EVENT (0)`, `CTRL_BREAK_EVENT (1)`, `CTRL_CLOSE_EVENT (2)`, and `CTRL_SHUTDOWN_EVENT (6)`.
   - `ConsoleCtrlHookGuard::install(stop_signal: Arc<AtomicBool>)` registers `SetConsoleCtrlHandler(..., 1)` on Windows, sets `stop_signal` on control events, and uninstalls cleanly (`SetConsoleCtrlHandler(..., 0)`) on `Drop`; returns `Err(STATUS_NOT_SUPPORTED)` on non-Windows.
   - `wait_for_stop_signal(stop_signal: &AtomicBool, poll_interval: Duration)` blocks deterministically until `stop_signal` becomes `true`.
   - `run_windows_service(&cfg, stop_signal, runner)` validates `cfg`, invokes `windows_service::service_dispatcher::start`, reports `StartPending -> Running -> StopPending -> Stopped` with `ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN`, sets `stop_signal` on `Stop` / `Shutdown`, and returns `Err(STATUS_NOT_SUPPORTED)` on non-Windows.
4. **Session 0 Entrypoint & Runtime Service Loops (`crates/openuwf-service/src/{main.rs,service.rs,ipc_server.rs}`, `#![forbid(unsafe_code)]`):**
   - `IpcPipeServer::run_win32_loop(&self, instance, stop)` accepts connections cleanly in a loop until `stop` becomes `true`, checking `stop` immediately after `accept()` returns before entering frame dispatch (avoiding any impersonation on shutdown poke connections) and backing off on transient accept errors by `accept_error_backoff_ms` (defaulting to `openuwf_win32::DEFAULT_PIPE_CONNECT_RETRY_MS`).
   - `OpenUwfService::spawn_ipc_loops(&self)` pre-creates both SDDL-protected `Win32NamedPipeListener` instances (`IpcEndpointRole::Admin` at `config.service.pipe_name`, `IpcEndpointRole::Telemetry` at `config.service.telemetry_pipe_name`) before spawning accept threads so pipes exist synchronously upon return, marks `ipc_active = true`, and returns empty `Ok(Vec::new())` on non-Windows hosts.
   - `OpenUwfService::stop(&self)` sets `stop_signal = true` and, when `ipc_active` was `true`, pokes both configured pipe paths using short-timeout `Win32NamedPipeClient::connect` (`openuwf_win32::DEFAULT_PIPE_CONNECT_RETRY_MS * 2` timeout) so blocked `ConnectNamedPipe` listeners exit deterministically.
   - `OpenUwfService::register_win32_wmi(&self)` invokes `register_win32_provider(self.wmi.clone(), &self.config.service)` on Windows (`Ok(None)` on non-Windows) while holding `Win32WmiRegistrar` alive until service teardown.
   - `main.rs` spawns both `spawn_ipc_loops()` (failing fast on bind error) and `spawn_telemetry_loops()`, attempts `register_win32_wmi()` (non-fatal warning if MOF schema is not yet compiled), runs interactive `ConsoleCtrlHookGuard` or `run_windows_service`, then stops and joins all worker threads cleanly before dropping WMI registration.
