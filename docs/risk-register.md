# OpenUWF — Test Baseline & Risk Register

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Baseline Commit:** `d3f8159` (`trunk`)

---

## 1. Automated Test Baseline (Linux Host)

| Metric | Value | Scope |
| :--- | :---: | :--- |
| **Total Automated Tests** | **224** | **184** user-mode (`--workspace --exclude openuwf-driver`) + **40** `openuwf-driver` |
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
| **R-01** | **P0** | `openuwf-driver` (`radix.rs`) | `RadixTree::insert_internal` frees replaced nodes (`free_single_node`) immediately without an epoch/RCU grace period for concurrent lock-free `get()` readers (Use-After-Free hazard at `DISPATCH_LEVEL`). | Add epoch/RCU deferred node reclamation in `RadixTree`, or route `RadixTree` operations through `ShardedOverlayMap` spinlocks until SMR is implemented. |
| **R-02** | **P0** | `openuwf-driver` (`dispatch.rs`) | `dispatch_volume_filter` only intercepts aligned 4 KB single-block reads (`sector_count == 8 && offset == 0`); multi-sector or unaligned reads fall through to `PassThrough`, risking stale reads over dirty overlay blocks. Raw IOCTL buffer casts also lack alignment checks. | Merge dirty overlay blocks on multi-sector/unaligned reads, use `read_unaligned` for IOCTL structs, and wire `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` / `IOCTL_OUWF_COMMIT_EXTENTS`. |
| **R-03** | **P1** | `openuwf-win32`, `openuwf-service` | `openuwf-win32` currently has 0 tests and only wraps `SetThreadExecutionState`. Named Pipe DACLs, `DeviceIoControl`, WFP callouts, SetupAPI PnP control, and `ProcessSentinel` termination are stubs/placeholders on Windows. | Implement Windows FFI shims in `openuwf-win32` behind safe wrappers, add Windows unit tests, and verify via the `windows-build` CI job. |
| **R-04** | **P1** | `openuwf-driver` (WDK / VM) | Driver has not yet been compiled with `cargo-wdk` against WDK 10/11 or loaded under `Driver Verifier` in Windows. | Build `.sys` with `nightly-x86_64-pc-windows-msvc` + `cargo-wdk` and validate on an isolated `D:` QCOW2 volume in QEMU/KVM with `Driver Verifier` + KDNET before attaching to `C:` (see [Testing Guide](testing-guide.md)). |
| **R-05** | **P2** | `openuwf-service`, `openuwf-ctl` | `MtlsManagementServer::serve_on_listener` currently uses plain TCP + `KeyedSha256Verifier` (`client: None`). `FleetTransportMode` (`Disabled \| PskAead \| Mtls`) is modeled in Spec 10 and `openuwf-protocol`, but `ChaCha20-Poly1305` (`PskAead`) and `rustls` (`Mtls`) wire ciphers are not yet wired. `NamedPipeTransport::transact` also does not validate `header.sequence_id`. | Fetch `chacha20poly1305` / `rustls` online, wire `PskAead` (`ChaCha20-Poly1305`) and `Mtls` (`rustls`) into `MtlsManagementServer` and `ouwfctl fleet send`, and validate `header.sequence_id` in `NamedPipeTransport`. |
| **R-06** | **P2** | Workspace Testing | All 224 tests are deterministic example-based tests; no property-based fuzzing (`proptest`/`cargo-fuzz`) or automated line/branch coverage gate (`cargo-llvm-cov`) is active. | Add `proptest` / fuzz targets for IPC framing, `OuwfBootSuperblock`, `calculate_block_extents`, and `RadixTree`, plus `cargo-llvm-cov` reporting in CI. |
