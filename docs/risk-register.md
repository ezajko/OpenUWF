# OpenUWF — Test Baseline & Risk Register

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Baseline Commit:** `6d1b64e` (`trunk`)  
**Remediation Tracker:** [Adversarial Review & Remediation Register](audit-remediation.md)

---

## 1. Automated Test Baseline (Linux Host)

| Metric | Value | Scope |
| :--- | :---: | :--- |
| **Total Automated Tests** | **272** | **211** user-mode (`--workspace --exclude openuwf-driver`) + **61** `openuwf-driver` |
| **Production Source (`crates/*/src/`)** | **12,574 LOC** | Across all 6 workspace crates |
| **Integration Tests (`crates/*/tests/`)** | **8,042 LOC** | Excluding inline `#[cfg(test)]` modules in `src/` |
| **`#[cfg(windows)]` Blocks** | **7** | Verified on Windows (`windows-latest` CI / VM), not executed on Linux |
| **Line/Branch Coverage Tooling** | Configured in CI | `cargo-llvm-cov` + `fuzz/` targets in `.github/workflows/ci.yml` |

### Test Categories
- **Protocol & Config Contracts (`openuwf-protocol`):** `#[no_std]` compilation, `ctl_code` bitmasking, IEEE 802.3 CRC32 vectors, `OuwfBootSuperblock` tampering/transition, 16-byte IPC framing & trailing-byte rejection, `WithSession` roundtrips, `OpenUwfConfig` and `LockdownProfile` validation boundaries.
- **Kernel Logic & Concurrency (`openuwf-driver`):** `RadixTree` ART node adaptation (`4→16→48→256`) and memory baseline checks, `OverlayCache` Tier 1/Tier 2 spillover and swap-slot rollback on I/O failure, `ShardedOverlayMap` RAII spinlock panic safety, `MinifilterExclusionTable`, and `ControlDeviceExtension`/`VolumeFilterExtension` dispatch.
- **Service & Policy Engines (`openuwf-service`):** `IpcDispatcher` lockout/session enforcement, `OpenUwfWmiDispatcher`, `StandardLockdownCoordinator` (apply, tick, break-glass, mid-sequence rollback), `WfpNetworkContainmentEngine`, `PnpPeripheralControlEngine`, `ProcessSentinel`, `DefaultWorkspaceManager`, `OverlayWatchdog`, `UdpTelemetryBeacon`, and `MtlsManagementServer`.
- **CLI, UI & Cross-Crate E2E (`openuwf-ctl`, `openuwf-ui`, `openuwf-service`):** CLI parsing, exit codes, `UiState` lock/re-login cleanup, loopback UDP discovery, loopback TCP `SignedCommandEnvelope` signing/verification, binary IPC wire-framing with `WithSession`, and `OpenUwfService::spawn_telemetry_loops()`.

---

## 2. Active Risk Register & Mitigations

| ID | Priority | Component | Risk Description | Mitigation |
| :--- | :---: | :--- | :--- | :--- |
| **R-01** | **P1** | `openuwf-driver` (`radix.rs`) | Internal ART node reclamation is now deferred via `active_readers` + `retired_nodes` (no node is freed while any `get()` reader traverses); in-place leaf overwrites and non-atomic node fields still rely on `ShardedOverlayMap` spinlock serialization in `OverlayCache`. | Keep `OverlayCache` accesses serialized via `ShardedOverlayMap` spinlocks on Windows until full RCU/EBR leaf reclamation is added for direct `RadixTree` callers. |
| **R-02** | **P1** | `openuwf-driver` (`dispatch.rs`) | Multi-sector/unaligned dirty-read merging, `read_unaligned` IOCTL parsing, `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` bypass, and `IOCTL_OUWF_COMMIT_EXTENTS` block-range flushing are implemented and tested; WDM/FltMgr IRP plumbing remains until WDK integration. | Connect `handle_commit_extents_with` to physical volume I/O during WDK/FltMgr integration (`R-04`). |
| **R-03** | **P1** | `openuwf-win32`, `openuwf-service` | `openuwf-win32` currently has 0 tests and only wraps `SetThreadExecutionState`. Named Pipe DACLs, `DeviceIoControl`, WFP callouts, SetupAPI PnP control, and `ProcessSentinel` termination are stubs/placeholders on Windows. | Implement Windows FFI shims in `openuwf-win32` behind safe wrappers, add Windows unit tests, and verify via the `windows-build` CI job. |
| **R-04** | **P1** | `openuwf-driver` (WDK / VM) | Driver has not yet been compiled with `cargo-wdk` against WDK 10/11 or loaded under `Driver Verifier` in Windows. | Build `.sys` with `nightly-x86_64-pc-windows-msvc` + `cargo-wdk` and validate on an isolated `D:` QCOW2 volume in QEMU/KVM with `Driver Verifier` + KDNET before attaching to `C:` (see [Testing Guide](testing-guide.md)). |
| **R-05** | **P2** | `openuwf-service`, `openuwf-ctl` | **Mitigated.** `NamedPipeTransport::validate_response_header` validates `message_type` and `sequence_id`; `MtlsManagementServer` and `ouwfctl fleet send` now implement `PskAead` (`ChaCha20-Poly1305`) and `Mtls` (`rustls` 1.3 with peer CN allowlisting), verified by loopback E2E tests. | Keep `FleetTransportMode::Disabled` restricted to isolated loopback/lab tests; use `PskAead` or `Mtls` in production. |
| **R-06** | **P2** | Workspace Testing | **Mitigated.** Deterministic PRNG fuzz/oracle stress tests cover IPC framing, `OuwfBootSuperblock`, `OverlayCache`/`dispatch_volume_filter`, and `RadixTree`; `cargo-llvm-cov` coverage and `fuzz/` (`libfuzzer-sys`) smoke checks are configured in `.github/workflows/ci.yml`. | Run `cargo fuzz run <target>` periodically on nightly for deep continuous fuzzing. |
