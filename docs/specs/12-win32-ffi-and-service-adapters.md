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
