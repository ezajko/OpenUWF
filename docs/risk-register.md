# OpenUWF — Test Baseline & Risk Register

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Baseline Commit:** `c4bba45` (`trunk`, synchronized with `T-01`–`T-05` test suite normalization)  
**Remediation Tracker:** [Adversarial Review & Remediation Register](audit-remediation.md)

---

## 1. Automated Test Baseline (Linux Host)

| Metric | Value | Scope |
| :--- | :---: | :--- |
| **Total Automated Tests** | **327** | **260** user-mode (`--workspace --exclude openuwf-driver`) + **67** `openuwf-driver` |
| **Production Source (`crates/*/src/`)** | **17,063 LOC** | Across all 6 workspace crates (`0` `.unwrap()` / `.expect()` across all 5 user-mode crates) |
| **Integration Tests (`crates/*/tests/`)** | **11,943 LOC** | Across 67 normalized files (shared `common/mod.rs` + domain suites; excluding inline `#[cfg(test)]` modules in `src/`) |
| **`#[cfg(windows)]` Blocks** | **9** | Across Rust source files (plus 2 `[target.'cfg(windows)'.dependencies]` Cargo blocks); compile-checked on `windows-latest` CI |
| **Line/Branch Coverage Tooling** | Configured in CI | `cargo-llvm-cov` + `fuzz/` targets in `.github/workflows/ci.yml` |

### Test Categories
- **Protocol & Config Contracts (`openuwf-protocol`):** `#[no_std]` compilation, `ctl_code` bitmasking, IEEE 802.3 CRC32 vectors, `OuwfBootSuperblock` tampering/transition, 16-byte IPC framing & trailing-byte rejection, `WithSession` + salted PBKDF2-HMAC-SHA256 `RequestAuthChallenge`/`AuthChallenge`/`AuthResponse` roundtrips (RFC 7914 vectors), `OpenUwfConfig` and `LockdownProfile` validation boundaries.
- **Kernel Logic & Concurrency (`openuwf-driver`):** `ShardedOverlayMap` RAII spinlock panic safety + generation-CAS lock-free I/O, `OverlayCache` Tier 1/Tier 2 spillover and swap-slot rollback on I/O failure, inward 4 KB `TRIM`/`UNMAP` reclamation, bounds/power/shared-read dispatch, legacy `RadixTree` ART baseline tests, `MinifilterExclusionTable`, and `ControlDeviceExtension`/`VolumeFilterExtension` dispatch.
- **Service & Policy Engines (`openuwf-service`):** `OpenUwfDriverBackend` (`DriverIoctlTransport` IOCTL wire marshaling, fail-closed magic/version/NTSTATUS mapping), dual-pipe `IpcPipeServer` (framing bounds + `IpcEndpointRole::Telemetry` privilege isolation), `IpcDispatcher` PBKDF2-HMAC-SHA256 challenge-response lockout/fail-closed verifier/`allow_elevated_admin_bypass` enforcement, `OpenUwfWmiDispatcher` (`CommitFileDeletion`, `ResetSettings` volume unprotection, JSON/TOML/`ProfileRepository` payload parsing, fail-closed lockdown checks, strict `CurrentSession=`/`DriveLetter` keys), `StandardLockdownCoordinator` (apply, tick, break-glass, token-checked `release()`, mid-sequence rollback), `WfpNetworkContainmentEngine` (IPv4/IPv6 + QUIC DoH/DoT, CIDR scoping), `PnpPeripheralControlEngine`, `ProcessSentinel`, `WindowsUpdateController` (`with_home_sku_hardening()`), `DefaultWorkspaceManager`, `ProfileRepository`, `OverlayWatchdog`, `UdpTelemetryBeacon`, `MtlsManagementServer`, and lock-poisoning fail-closed tests.
- **CLI, UI & Cross-Crate E2E (`openuwf-ctl`, `openuwf-ui`, `openuwf-service`):** CLI parsing, exit codes, `transact_over_stream` binary client framing, `UiState` lock/re-login cleanup and poisoned-mutex fail-closed error handling, `ApplicationWindow` (`winsafe` 0.0.29 config checks + `ActiveTab::WorkstationLockdown`), PowerShell/INF invariants, shipped `deploy/` TOML validation, loopback UDP discovery, loopback TCP `PskAead` (`ChaCha20-Poly1305`) & `Mtls` (`rustls` 1.3 + DER CN allowlist) command dispatch, binary IPC wire-framing with `WithSession`, and `OpenUwfService::spawn_telemetry_loops()`.

---

## 2. Active Risk Register & Mitigations

| ID | Priority | Component | Risk Description | Mitigation |
| :--- | :---: | :--- | :--- | :--- |
| **R-01** | **P1** | `openuwf-driver` (`sharded_map.rs`, `radix.rs`) | **Mitigated on host.** Replaced `RadixTree` in active `OverlayCache` paths with `ShardedOverlayMap` using per-slot generation CAS so disk I/O executes outside `KernelExSpinLock`; legacy `RadixTree` retains deferred internal-node reclamation via `active_readers` + `retired_nodes`. | Keep `OverlayCache` on `ShardedOverlayMap` (lock-free I/O outside spinlocks) and keep `RadixTree` deprecated until full RCU/EBR leaf reclamation is added. |
| **R-02** | **P1** | `openuwf-driver` (`dispatch.rs`, `cache.rs`) | **Host logic mitigated; WDM/FltMgr IRP plumbing pending.** Multi-sector unaligned dirty-read merging, DSM `TRIM`/`UNMAP` inward 4 KB rounding, `SwapAlloc` rollback, `MAX_EXTENT_SECTORS` bounds guard, `IRP_MJ_POWER` hibernate-only suppression, shared `&self` `Read`, and `IOCTL_OUWF_*` contracts are verified in simulation tests; WDM/FltMgr IRP wiring remains until WDK integration. | Connect `handle_commit_extents_with` and filter hooks to physical WDM/FltMgr IRPs during Batch 5 (`R-04`). |
| **R-03** | **P1** | `openuwf-win32`, `openuwf-service`, `openuwf-ui`, `openuwf-ctl` | **`A-16a` portable IOCTL & dual-pipe adapters mitigated; `A-16b` Windows FFI pending toolchain.** `openuwf-win32` has host contract tests (`ES_*` bitmasks and non-Windows no-op parity in `tests/power.rs`) and currently only wraps `SetThreadExecutionState`; native Named Pipe SDDL handles, `DeviceIoControl` `HANDLE`, `IWbemDecoupledRegistrar`, WFP callouts, SetupAPI PnP control, `ProcessSentinel` termination, SCM dispatcher, and Session 1 UI hooks await Windows SDK compilation. | Implement audited Windows FFI shims in `openuwf-win32` per Spec 12, add Windows tests, and verify via `windows-build` CI and VM testing (`A-16b`). |
| **R-04** | **P1** | `openuwf-driver` (WDK / VM) | Driver has not yet been compiled with `cargo-wdk` against WDK 10/11 or loaded under `Driver Verifier` in Windows. | Build `.sys` with `nightly-x86_64-pc-windows-msvc` + `cargo-wdk` and validate on an isolated `D:` QCOW2 volume in QEMU/KVM using [OpenUWF.Acceptance.Tests.ps1](../scripts/powershell/Tests/OpenUWF.Acceptance.Tests.ps1) under `Driver Verifier` + KDNET before attaching to `C:` (`A-17`, [Testing Guide](testing-guide.md)). |
| **R-05** | **P2** | `openuwf-service`, `openuwf-ctl`, `openuwf-ui` | **Mitigated.** `NamedPipeTransport::validate_response_header` validates `message_type` and `sequence_id`; `MtlsManagementServer` and `ouwfctl fleet send` enforce `PskAead` (CSPRNG 96-bit nonces + domain-bound AAD + HMAC-SHA256 + fail-closed `OUWF_FLEET_KEY`) and `Mtls` (`rustls` 1.3 + strict DER Subject CN allowlist + bounded line reads); IPC auth enforces salted PBKDF2-HMAC-SHA256 challenge-response and fail-closed unconfigured verifiers. | Keep `FleetTransportMode::Disabled` restricted to isolated loopback tests; require `passphrase_hash` verifier or explicit `allow_elevated_admin_bypass` in production. |
| **R-06** | **P2** | Workspace Testing | **Mitigated.** Deterministic PRNG fuzz/oracle stress tests + 5 `libfuzzer-sys` targets (`fuzz_ipc_framing`, `fuzz_superblock`, `fuzz_block_extents`, `fuzz_der_cert_cn`, `fuzz_wmi_and_config_parsers`), `cargo clippy`, `miri`, `TSan`, timed fuzz smoke runs, and `cargo-llvm-cov --fail-under-lines` gates in `.github/workflows/ci.yml`. | Run `cargo fuzz run <target>` periodically on nightly for deep continuous fuzzing. |
