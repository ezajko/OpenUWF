# OpenUWF — Test Suite Refactoring & Expansion Plan

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Baseline Commit:** `bead8cc` (`trunk`, 282 tests passing: 221 user-mode + 61 `openuwf-driver`)  
**Related Docs:** [Testing Guide](testing-guide.md) | [Test Baseline & Risk Register](risk-register.md) | [Remediation Register](audit-remediation.md)

---

## 1. Objectives & Architectural Rules

1. **Eliminate catch-all `edge_cases_tests.rs` monoliths:** Negative, boundary, and regression cases live beside the subsystem tests they verify instead of separate multi-thousand-line junk-drawer files.
2. **Enforce domain-driven naming:** Replace audit-batch identifiers (`test_a06_*`..`test_a12_*`) and mixed/compound filenames (`ram_overlay_lifecycle.rs`, `sharded_map_and_minifilter_tests.rs`, `driver_backend_and_ipc_tests.rs`) with behavior- and subsystem-scoped names.
3. **Reduce Cargo linker binary overhead while keeping small files:** Use a small, uniform set of top-level `tests/<domain>.rs` binary entrypoints (~2–6 per crate) declaring clean single-topic submodules under `tests/<domain>/<topic>.rs` (~80–350 lines per file), plus a strictly crate-local `tests/common/mod.rs` fixture module.
4. **Preserve safety and CI invariants per commit:**
   - Zero lost tests or weakened assertions across Phase 1 (exact count stays `>= 282`).
   - All user-mode crates retain `#![forbid(unsafe_code)]`; zero `.unwrap()` added to `src/`.
   - Every commit passes `cargo fmt --check`, `RUSTFLAGS="-D warnings" cargo test --offline --workspace --exclude openuwf-driver`, and `RUSTFLAGS="-D warnings" cargo test --offline -p openuwf-driver`.

---

## 2. Target Normalized Structure (Phase 1)

### `crates/openuwf-ui/tests/` (12 tests -> 2 domain binaries)
```text
crates/openuwf-ui/tests/
├── common/mod.rs
├── config.rs         # UI config defaults, validation, boundaries, JSON roundtrip
└── state.rs          # UiState lifecycle, controller auth/wrapping, ApplicationWindow, poisoned mutex checks
```

### `crates/openuwf-protocol/tests/` (52 tests -> 4 domain binaries)
```text
crates/openuwf-protocol/tests/
├── config.rs         # config/{schema,paths_and_boundaries}.rs
├── ipc.rs            # ipc/{framing,session_auth,fuzz}.rs
├── ioctl.rs          # ioctl/{codes,superblock,fuzz}.rs
└── lockdown.rs       # lockdown/{profile,telemetry}.rs
```

### `crates/openuwf-ctl/tests/` (37 tests -> 2 domain binaries)
```text
crates/openuwf-ctl/tests/
├── cli.rs            # cli/{parsing,execution}.rs + common helpers
└── fleet.rs          # fleet/{discovery,crypto,deploy_validation}.rs
```

### `crates/openuwf-driver/tests/` (48 integration tests -> 4 domain binaries; keep 13 inline `#[cfg(test)]` in `src/`)
```text
crates/openuwf-driver/tests/
├── common/mod.rs
├── data_structures.rs    # data_structures/{radix_art,sharded_map,bitmap_and_swap}.rs
├── overlay.rs            # overlay/{ram_lifecycle,tier_spillover,trim_reclaim}.rs
├── dispatch.rs           # dispatch/{volume_io,ioctl_control,power}.rs
└── boot_and_filter.rs    # boot_and_filter/{superblock,minifilter}.rs
```

### `crates/openuwf-service/tests/` (120 tests -> 6 domain binaries)
```text
crates/openuwf-service/tests/
├── common/mod.rs
├── backend.rs            # backend/{mock_backend,driver_backend,watchdog}.rs
├── ipc.rs                # ipc/{dispatcher,auth,pipe_server}.rs
├── wmi.rs                # WMI instance, method, payload, and fail-closed tests
├── lockdown.rs           # lockdown/{coordinator,network_wfp,peripherals,process_sentinel,desktop_shell,environment,updates,workspace,preflight}.rs
├── fleet.rs              # fleet/{beacon,replay_guard,mtls_and_psk}.rs
└── service_and_e2e.rs    # service_and_e2e/{config_store,cross_crate}.rs
```

---

## 3. Sequential Execution Checklist (One Atomic Commit per Task)

### Phase 1 — Test Layout Normalization (Existing 282 Tests Preserved)
- [x] **T-01 (`openuwf-ui`):** Normalize `tests/{config_tests,state_tests}.rs` -> `tests/{common/mod,config,state}.rs`; rename `test_a11_application_window_*` to `test_application_window_config_validation_and_lockdown_tab`. *(Done: 12 tests verified passing)*
- [x] **T-02 (`openuwf-protocol`):** Dissolve `edge_cases_tests.rs` and fold telemetry/session/superblock/config cases into `tests/{config,ipc,ioctl,lockdown}.rs` submodules. *(Done: 54 tests across 4 domain binaries verified passing)*
- [x] **T-03 (`openuwf-ctl`):** Dissolve `edge_cases_tests.rs` into `tests/cli/{parsing,execution}.rs` and `tests/fleet/{discovery,crypto,deploy_validation}.rs`; rename `test_a12_*` to `test_powershell_and_inf_deployment_invariants`. *(Done: 37 tests across 2 domain binaries verified passing)*
- [x] **T-04 (`openuwf-driver`):** Extract `common/mod.rs` and dissolve `edge_cases_tests.rs`, `sharded_map_and_minifilter_tests.rs`, `ram_overlay_lifecycle.rs`, `hybrid_boot_immutability.rs`, and `arctic_art_tests.rs` into `data_structures`, `overlay`, `dispatch`, and `boot_and_filter`. *(Done: 65 driver tests verified passing — 52 integration across 4 domain binaries + 13 inline unit tests)*
- [x] **T-05 (`openuwf-service`):** Extract `common/mod.rs` and consolidate all 19 integration files (including `edge_cases_tests.rs` and `driver_backend_and_ipc_tests.rs`) into 6 domain binaries (`backend`, `ipc`, `wmi`, `lockdown`, `fleet`, `service_and_e2e`) with topic submodules (129 integration tests); replace `test_a06_*`/`test_a07_*`/`test_a08_*`/`test_a09_*` prefixes with behavior names.
- [x] **T-06 (Docs Sync):** Update test file references across [docs/testing-guide.md](testing-guide.md), [docs/risk-register.md](risk-register.md), and [docs/audit-remediation.md](audit-remediation.md) where paths were reorganized. *(Phase 1 Complete: 297 automated tests passing with zero warnings)*

### Phase 2 — Coverage Gaps & Verification Hardening (Linux Host & CI)
- [x] **T-07 (`openuwf-win32` & `MaintenanceRunner`):** Add host contract tests for `openuwf-win32` (`ES_*` flags, `set_thread_execution_state` non-Windows no-op parity) and dedicated tests in `openuwf-service` (`backend/maintenance.rs`) covering `MaintenanceRunner::is_active()` and concurrent re-entry rejection (`0xC00000A2`). *(Done: +5 tests; 302 total verified passing)*
- [x] **T-08 (Binary / CLI Process Tests):** Add `std::process::Command::new(env!("CARGO_BIN_EXE_*"))` tests for `ouwfctl` (`cli/binary.rs`) and `OpenUWFService` (`service_and_e2e/binary.rs`) testing `--help`, `--version`, `--init-config`, corrupt `--config`, and real `stdin` pipe EOF/overlong input handling with `--password-stdin`. *(Done: bounded stdin read at 4,096 bytes + 6 process tests; 308 total verified passing)*
- [x] **T-09 (Schema & Wire Golden-Vector Parity):** *(Done: +8 tests; 316 total verified passing)*
  - Parse `mof/openuwf.mof` inside `openuwf-service/tests/wmi/mof_parity.rs` to assert every CIM class, method, and `[in]`/`[out]` parameter matches `OpenUwfWmiDispatcher`.
  - Pin canonical serialized Postcard/header/IOCTL golden byte arrays in `openuwf-protocol` (`ipc/golden_vectors.rs`, `ioctl/abi_layout.rs`) to guard cross-boundary ABI stability.
- [x] **T-10 (Fault-Injection & Stream Resilience):** *(Done: symlink fail-closed hardening in `ConfigStore` + `ProfileRepository::list_profiles` and +5 fault-injection tests; 321 total verified passing)*
  - Test `IpcPipeServer` and `transact_over_stream` against a `ChunkedStream` adapter yielding 1–3 bytes per `read()`, injecting `ErrorKind::Interrupted`, and mid-frame EOF (`ipc/stream_faults.rs`).
  - Test `ConfigStore` / `ProfileRepository` against existing `.toml.tmp` files, symlinked profile/config entries, and read-only directory permissions, plus clean `OpenUwfService::spawn_telemetry_loops()` + `stop()` thread join verification.
- [x] **T-11 (Concurrency & Oracle Stress):** *(Done: +4 stress tests across service dispatchers and driver differential oracle; 325 total verified passing)*
  - Multi-threaded contention tests across `OpenUwfWmiDispatcher` + `StandardLockdownCoordinator` + `IpcDispatcher` + `validate_token` (`service_and_e2e/concurrency.rs`).
  - Randomized differential stress comparing `ShardedOverlayMap` + `OverlayCache` (including disk write/flush errors and `TRIM`/`UNMAP`) against a `BTreeMap<u64, [u8; 4096]>` oracle (`data_structures/concurrency_stress.rs`).
- [x] **T-12 (Sanitizers, Miri, Coverage Gates & Fuzzing):** *(Done: added 2 new fuzz targets + corpus regression tests + CI Miri/TSan/fuzz-smoke/coverage gates under `workflow_dispatch`; 327 total verified passing)*
  - Add `fuzz_der_cert_cn` (targeting `parse_subject_cn_from_cert_der`) and `fuzz_wmi_and_config_parsers` under `fuzz/fuzz_targets/`.
  - Extend `.github/workflows/ci.yml` with timed `cargo fuzz run` smoke checks, `cargo miri test` (`openuwf-protocol`, `openuwf-driver` lock-free structures), `TSan` concurrency job, and `cargo-llvm-cov --fail-under-lines` thresholds.

### Phase 3 — Windows SDK / VM Tier (Coupled with `A-16b` & `A-17`)
- [x] **T-13 (Windows Native & QEMU/KVM Acceptance Suite):** Enable `openuwf-win32` native Windows integration tests on `windows-build` CI and automate `docs/testing-guide.md` §4.3 via reproducible Pester (`scripts/powershell/Tests/OpenUWF.Acceptance.Tests.ps1`) scripts for `D:`/`C:` VM verification under `Driver Verifier`. *(Done: Pester acceptance suite + `#[cfg(windows)]` `openuwf-win32` test + `windows-build` CI test step + host invariant validation committed; Windows/VM execution runs alongside `A-16b`/`A-17`)*
