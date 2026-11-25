# OpenUWF Technical Specification: 03 — Session 0 System Service & Native UWF Backend

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-service`  
**Target:** Session 0 Windows Service, Local IPC Server & Microsoft UWF Passthrough Backend  

---

## 1. Overview & Objectives

`OpenUWFService.exe` is the Session 0 orchestration engine of the OpenUWF workstation lifecycle suite. It runs with `NT AUTHORITY\SYSTEM` privileges, managing the write filter state machine, overlay watchdogs, maintenance windows, and local Named Pipe IPC communications.

### Key Architectural Pillars
1. **Zero Hardcoding & Dynamic Expansion:** All service operational parameters (pipe names, poll intervals, overlay thresholds, timeouts, and script runner paths) are populated via typed `OpenUwfConfig` structures. File paths with system placeholders (`%SystemDrive%`, `%ProgramData%`, `%SystemRoot%`) are expanded at runtime.
2. **Dual-Backend Abstraction (`WriteFilterBackend`):** Decouples the service engine from concrete driver implementations:
   - **`NativeMsUwfBackend`:** Interacts with native Microsoft UWF on Windows Enterprise, Education, and IoT LTSC via WMI (`root\standardcimv2\embedded`).
   - **`OpenUwfDriverBackend`:** Interacts with the custom Ring 0 `openuwf.sys` driver via IOCTLs and publishes the decoupled WMI namespace (`root\openuwf`) on Windows Pro and Home.
   - **`MockWriteFilterBackend`:** In-memory simulated backend for 100% test coverage and cross-platform verification without kernel drivers.
3. **Restricted Named Pipe IPC Server:** Serves administrative requests from `ouwfctl.exe` and `OpenUWF-UI.exe`. Security is strictly enforced using Win32 Discretionary Access Control Lists (DACLs) limiting access to `SYSTEM` and `BUILTIN\Administrators`.
4. **Abstracted Maintenance Runner:** Decoupled from any specific package manager (per ADR-004). Executes configured script tasks (PowerShell, Winget, Chocolatey, etc.) during thawed windows with timeout and jitter controls.
5. **Overlay Telemetry Watchdog:** Continuously polls overlay metrics at configurable intervals (`poll_interval_ms`, default: 2,000 ms), raising warning notifications at 80% and scheduling emergency graceful reboots at 92% to prevent kernel memory exhaustion.

---

## 2. Windows Service Lifecycle & Modes of Operation

The service binary supports dual execution modes:
1. **Service Control Manager (SCM) Mode (Production):**
   - Registered with Windows SCM as `SERVICE_WIN32_OWN_PROCESS`.
   - Responds to `ServiceControl::Stop`, `ServiceControl::Shutdown`, and `ServiceControl::Interrogate`.
   - Reports service states: `StartPending`, `Running`, `StopPending`, `Stopped`.
2. **Console / Diagnostic Mode (`--console`):**
   - Allows running the service interactively from an elevated terminal for troubleshooting, diagnostics, and testing on non-Windows environments.
   - Listens for `Ctrl + C` (SIGINT) to initiate a graceful shutdown.

---

## 3. `WriteFilterBackend` Abstraction Trait

```rust
use openuwf_protocol::{FilterStatusDto, OverlayTelemetryDto, OuwfError};

/// Abstract trait representing an underlying write filter implementation.
pub trait WriteFilterBackend: Send + Sync {
    /// Queries the operational status of the filter and all tracked volumes.
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError>;

    /// Enables or disables write filter protection.
    /// If `immediate` is true, attempts to disarm or arm without a reboot if supported.
    fn set_protection(&self, enable: bool, immediate: bool) -> Result<(), OuwfError>;

    /// Sets the system to remain thawed for N consecutive boot cycles.
    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError>;

    /// Returns byte-accurate metrics for Tier 1 RAM and Tier 2 Disk overlay consumption.
    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError>;

    /// Adds a volume drive letter (e.g. 'C') to the protection list.
    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;

    /// Removes a volume drive letter from the protection list.
    fn unprotect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;

    /// Synchronously flushes dirty overlay blocks for a target file to physical disk.
    fn commit_file(&self, path: &str) -> Result<(), OuwfError>;

    /// Registers a persistent path exclusion that bypasses write redirection.
    fn add_exclusion(&self, path: &str) -> Result<(), OuwfError>;

    /// Removes a persistent path exclusion.
    fn remove_exclusion(&self, path: &str) -> Result<(), OuwfError>;
}
```

---

## 4. Microsoft UWF Passthrough Backend (`NativeMsUwfBackend`)

When running on Windows Enterprise, Education, or IoT LTSC SKUs, `NativeMsUwfBackend` communicates with Microsoft's native WMI provider in the `root\standardcimv2\embedded` namespace.

### 4.1 WMI Mapping Matrix

| `WriteFilterBackend` Method | Native WMI Class & Method | Microsoft WDK API Reference |
| :--- | :--- | :--- |
| `get_status()` | Query `UWF_Filter` & `UWF_Volume` | `UWF_Filter.CurrentEnabled`, `NextEnabled` |
| `set_protection(true)` | `UWF_Filter.Enable()` | Schedules driver arming on next boot |
| `set_protection(false)` | `UWF_Filter.Disable()` | Schedules driver disarming on next boot |
| `thaw_for_reboots(N)` | `UWF_Filter.Disable()` + State Tracking | Decrements registry counter `ThawRebootsRemaining` |
| `get_overlay_telemetry()` | Query `UWF_Overlay` | `OverlayConsumptionMB`, `AvailableSpaceMB` |
| `protect_volume(drive)` | `UWF_Volume.Protect()` | Keyed by `DriveLetter` (e.g. `"C:"`) |
| `unprotect_volume(drive)` | `UWF_Volume.Unprotect()` | Keyed by `DriveLetter` |
| `commit_file(path)` | `UWF_Volume.CommitFile(path)` | Flushes dirty cache blocks to disk |
| `add_exclusion(path)` | `UWF_Volume.AddExclusion(path)` | Persists path across reboots |
| `remove_exclusion(path)` | `UWF_Volume.RemoveExclusion(path)` | Resumes write filtering on path |

---

## 5. Session 0 Named Pipe IPC Server Architecture

### 5.1 Security Descriptor & Access Control (DACL)
To guarantee security isolation in Session 0, the Named Pipe endpoint (`\\.\pipe\OpenUWF_IPC`) applies a Win32 Security Descriptor defined via Security Descriptor Definition Language (SDDL):

$$\text{SDDL} = \texttt{D:(A;;GA;;;SY)(A;;GA;;;BA)}$$

- `D:` Discretionary Access Control List (DACL).
- `(A;;GA;;;SY)`: Allow Generic All (`GA`) to `NT AUTHORITY\SYSTEM` (SID: `S-1-5-18`).
- `(A;;GA;;;BA)`: Allow Generic All (`GA`) to `BUILTIN\Administrators` (SID: `S-1-5-32-544`).
- Connections attempted by standard, unprivileged user accounts (e.g. students or kiosk visitors in Session 1) are rejected at the kernel driver layer with `STATUS_ACCESS_DENIED`.

### 5.2 Multi-Client Request Dispatching Loop
1. The server binds `\\.\pipe\OpenUWF_IPC` using `PIPE_ACCESS_DUPLEX` and `PIPE_TYPE_BYTE | PIPE_WAIT`.
2. Dedicated worker tasks handle incoming client connections.
3. Reads fixed 16-byte `IpcHeader`, validates `OUWF_IPC_MAGIC` and `OUWF_IPC_VERSION`.
4. Deserializes `IpcRequest` using `postcard`.
5. Authenticates administrative operations if required (`AuthConfig`).
6. Dispatches request to the active `WriteFilterBackend` or `MaintenanceRunner`.
7. Serializes `IpcResponse` into framed binary and flushes response to the client.

---

## 6. Overlay Telemetry Watchdog & Emergency Crash Guard

```
┌────────────────────────────────┐
│   Watchdog Background Thread   │
└───────────────┬────────────────┘
                │ Polling Interval (default: 2,000 ms)
                ▼
┌────────────────────────────────┐
│ backend.get_overlay_telemetry()│
└───────────────┬────────────────┘
                │
                ├─────────────────────────────────────────┐
                ▼                                         ▼
   Usage >= Warning Threshold (80%)          Usage >= Critical Limit (92%)
   ┌─────────────────────────────┐           ┌─────────────────────────────┐
   │ Broadcast Toast Notification│           │ Trigger Emergency Countdown │
   │ to Interactive Sessions     │           │ (InitiateSystemShutdownExW) │
   └─────────────────────────────┘           └─────────────────────────────┘
```

1. **Watchdog Loop:** Executes every `poll_interval_ms` (configurable, default: 2,000 ms).
2. **Warning State ($\ge 80\%$):** Dispatches warning toasts to interactive user sessions: *"Warning: Workstation overlay buffer is 80% full. Save all open work."*
3. **Critical State ($\ge 92\%$):** Initiates an automated 60-second countdown graceful reboot via Win32 `InitiateSystemShutdownExW` to avert kernel memory exhaustion and BSoD bugchecks.

---

## 7. Decoupled Package Maintenance Runner (`MaintenanceRunner`)

In accordance with ADR-004, package management is unopinionated and abstracted:
1. `MaintenanceConfig` supplies the executable runner path (`script_runner_path`, e.g. `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) and timeout.
2. Upon receiving `IpcRequest::TriggerMaintenance { profile_name }`, the runner:
   - Sets the write filter to thaw for 1 reboot (`thaw_for_reboots(1)`).
   - Spawns the maintenance script passing `--profile <profile_name>`.
   - Enforces `execution_timeout_seconds` (default: 1,800 s / 30 mins).
   - Captures stdout/stderr for audit logging.
   - Re-arms the write filter upon task completion and initiates a system reboot.

---

## 8. Verification & Test Plan

1. **Backend Contract Tests:**
   - Verify `MockWriteFilterBackend` state machine transitions for all operations (`Enable`, `Disable`, `Thaw`, `VolumeProtect`, `Commit`, `Exclusions`).
2. **IPC Dispatcher Tests:**
   - Verify server correctly decodes client requests, executes backend methods, and formats `IpcResponse` packets.
   - Verify rejection of unauthenticated requests when authentication is configured.
3. **Watchdog Threshold Tests:**
   - Verify watchdog triggers warning at 80% and emergency shutdown trigger at 92%.
   - Verify safe operation when overlay consumption is within normal operating ranges (<80%).
4. **Maintenance Execution Tests:**
   - Verify `MaintenanceRunner` executes scripts, handles timeout limits, and properly captures process output.

---

## 9. Architectural Revisions (2026-11-25 Audit — ADR-013 & ADR-014)

1. **Configuration Persistence (`ConfigStore`) & Registry Parameters:**
   - `openuwf-service` resolves its TOML configuration file in strict priority order: `--config <PATH>` -> `OUWF_CONFIG_PATH` -> `%ProgramData%\OpenUWF\config.toml`. Supports `--init-config` to write validated defaults with `SYSTEM` + `Administrators` ACLs.
   - Malformed or semantically invalid config files fail startup deterministically.
   - Runtime configuration mutations perform an atomic temp-write + rename and, when `C:` is Frozen, synchronously persist via `CommitFile` / persistent exclusion so settings survive reboot.
   - Boot-critical driver state (`next_enabled`, `thaw_reboots_remaining`, swap extent layout) is synchronized with `HKLM\SYSTEM\CurrentControlSet\Services\openuwf\Parameters`.
2. **Service Runtime Wiring & FFI Isolation:**
   - `crates/openuwf-service` enforces `#![forbid(unsafe_code)]`; all Win32/SCM/NamedPipe/WMI/WFP/SetupAPI calls live in `crates/openuwf-win32`.
   - `main.rs` wires `windows-service` SCM dispatcher (`StartPending`, `Running`, `StopPending`, `Stopped`) and a `Ctrl+C` console signal handler, spawning the Named Pipe IPC server, `OverlayWatchdog` background loop (real toast + `InitiateSystemShutdownExW`), and decoupled WMI registration (`IWbemDecoupledRegistrar`).
3. **Two-Endpoint Named Pipe IPC & Token Impersonation:**
   - Admin pipe (`\\.\pipe\OpenUWF_IPC`, SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)`) authenticates callers via `ImpersonateNamedPipeClient` + `CheckTokenMembership(WinBuiltinAdministratorsSid)`, enforcing `AuthConfig` challenge-response + `active_tokens` verification when passphrase auth is enabled.
   - Read-only telemetry pipe (`ServiceConfig.telemetry_pipe_name`) allows non-admin interactive sessions (`openuwf-ui`) to query `GetStatus`, `GetOverlayTelemetry`, and `QueryLockdownStatus` safely.
4. **Backend Trait & Drivers:**
   - `WriteFilterBackend` includes `get_exclusions()` and `set_overlay_thresholds(warning, critical)`.
   - `OpenUwfDriverBackend` communicates with `openuwf.sys` via `IOCTL_OUWF_*` (`openuwf-win32`); `NativeMsUwfBackend` maps WMI `root\standardcimv2\embedded` only for operations supported natively by `uwfflt.sys` (returning explicit `Unsupported` errors for immediate disarm without reboot).
   - `MaintenanceRunner` spawns `script_runner_path` with `execution_timeout_seconds`, captures stdout/stderr, arms/restores protection, and triggers reboot.
