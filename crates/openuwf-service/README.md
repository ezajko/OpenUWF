# `openuwf-service`

Session 0 `SYSTEM` service, IPC server, WMI provider, telemetry server, and 7-subdomain lockdown engine (`openuwf-service.exe`).

## Problem

Kernel drivers cannot parse TOML profiles, authenticate administrators, host WMI/CIM providers, or enforce user-mode policies (network DNS/WFP rules, process allowlists, clipboard/watermark hooks, audio/power locks, ephemeral scratchpads, and Windows Update pausing).

## Solution

- **`dispatcher.rs` (`IpcDispatcher`)**: Handles `IpcRequest` messages over Named Pipes, manages SHA-256 session tokens with TTL/capacity caps, enforces `WithSession` token validation on privileged requests when a passphrase is configured, and enforces constant-time passphrase verification with timed lockout.
- **`backend/mod.rs`**: `WriteFilterBackend` trait abstracting `MockWriteFilterBackend` (testing) and `NativeMsUwfBackend` (Windows).
- **`wmi/mod.rs` (`OpenUwfWmiDispatcher`)**: Decoupled WMI provider for `root\openuwf` exposing `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, and `OpenUWF_Lockdown` (`mof/openuwf.mof`).
- **`watchdog.rs` (`OverlayWatchdog`)**: Polls overlay usage against warning and critical reboot thresholds, handling `NaN` safely.
- **`telemetry/mod.rs` & `service.rs`**: `UdpTelemetryBeacon` (`run_loop`) for fleet discovery and `MtlsManagementServer` (`serve_on_listener`) with `KeyedSha256Verifier` signature checks and `ReplayGuard`, spawned via `OpenUwfService::spawn_telemetry_loops()`.
- **`lockdown/`**: `StandardLockdownCoordinator` orchestrates 7 engines (`WfpNetworkContainmentEngine`, `PnpPeripheralControlEngine`, `ProcessSentinel`, `Win32DesktopShellEngine`, `Win32EnvironmentGuardEngine`, `DefaultWorkspaceManager`, `WindowsUpdateController`) plus `StandardPreFlightChecker` with automatic rollback if any engine fails during `apply_profile`.
- **`config_store.rs` & `maintenance.rs`**: Atomic config persistence (`ConfigStore`), profile repository, and maintenance script runner.

## Constraints

- `#![forbid(unsafe_code)]`.

## References

- [Spec 03: Service and Native Backend](../../docs/specs/03-service-and-native-backend.md)
- [Spec 08: Workstation Lockdown Framework](../../docs/specs/08-workstation-lockdown-framework.md)
- [Spec 09: Fleet Telemetry & mTLS](../../docs/specs/09-fleet-telemetry-and-mtls.md)
- [WMI Schema: `mof/openuwf.mof`](../../mof/openuwf.mof)
