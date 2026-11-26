# OpenUWF — Test Baseline & Risk Register

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Baseline Commit:** `d3f8159` (`trunk`)

---

## 1. Automated Test Baseline (Linux Host)

| Metric | Value | Scope |
| :--- | :---: | :--- |
| **Total Automated Tests** | **229** | **186** user-mode (`--workspace --exclude openuwf-driver`) + **43** `openuwf-driver` |
| **Production Source (`crates/*/src/`)** | **12,574 LOC** | Across all 6 workspace crates |
| **Integration Tests (`crates/*/tests/`)** | **8,042 LOC** | Excluding inline `#[cfg(test)]` modules in `src/` |
| **`#[cfg(windows)]` Blocks** | **7** | Verified on Windows (`windows-latest` CI / VM), not executed on Linux |
| **Line/Branch Coverage Tooling** | Not configured | Pending `cargo-llvm-cov` integration in CI |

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
| **R-02** | **P1** | `openuwf-driver` (`dispatch.rs`) | Multi-sector/unaligned dirty-read merging and `read_unaligned` IOCTL parsing are now implemented and oracle-tested; `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` and `IOCTL_OUWF_COMMIT_EXTENTS` remain unwired until WDK integration. | Wire `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` and `IOCTL_OUWF_COMMIT_EXTENTS` alongside WDK/FltMgr integration (`R-04`). |
| **R-03** | **P1** | `openuwf-win32`, `openuwf-service` | `openuwf-win32` currently has 0 tests and only wraps `SetThreadExecutionState`. Named Pipe DACLs, `DeviceIoControl`, WFP callouts, SetupAPI PnP control, and `ProcessSentinel` termination are stubs/placeholders on Windows. | Implement Windows FFI shims in `openuwf-win32` behind safe wrappers, add Windows unit tests, and verify via the `windows-build` CI job. |
| **R-04** | **P1** | `openuwf-driver` (WDK / VM) | Driver has not yet been compiled with `cargo-wdk` against WDK 10/11 or loaded under `Driver Verifier` in Windows. | Build `.sys` with `nightly-x86_64-pc-windows-msvc` + `cargo-wdk` and validate on an isolated `D:` QCOW2 volume in QEMU/KVM with `Driver Verifier` + KDNET before attaching to `C:` (see [Testing Guide](testing-guide.md)). |
| **R-05** | **P2** | `openuwf-service`, `openuwf-ctl` | `MtlsManagementServer::serve_on_listener` currently uses plain TCP + `KeyedSha256Verifier` (`client: None`). `FleetTransportMode` (`Disabled \| PskAead \| Mtls`) is modeled in Spec 10 and `openuwf-protocol`, but `ChaCha20-Poly1305` (`PskAead`) and `rustls` (`Mtls`) wire ciphers are not yet wired. `NamedPipeTransport::transact` also does not validate `header.sequence_id`. | Fetch `chacha20poly1305` / `rustls` online, wire `PskAead` (`ChaCha20-Poly1305`) and `Mtls` (`rustls`) into `MtlsManagementServer` and `ouwfctl fleet send`, and validate `header.sequence_id` in `NamedPipeTransport`. |
| **R-06** | **P2** | Workspace Testing | Deterministic PRNG fuzz/oracle stress tests now cover IPC framing, `OuwfBootSuperblock`, `OverlayCache`/`dispatch_volume_filter`, and `RadixTree`; automated line/branch coverage (`cargo-llvm-cov`) is not yet active in CI. | Add `cargo-llvm-cov` coverage reporting in CI and `cargo-fuzz` targets for continuous fuzzing. |
