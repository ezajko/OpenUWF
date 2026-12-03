# OpenUWF — Adversarial Review & Remediation Register

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Audit Baseline Commit:** `6d1b64e` (`trunk`)  
**Scope:** Specs 01–11, all 6 workspace crates, `mof/`, `deploy/`, `scripts/powershell/`, `.github/workflows/ci.yml`, `fuzz/`, and `AGENTS.md` compliance.

Each remediation item must follow the standard workflow: **Spec → Test (TDD) → Code → Docs → Verify → Atomic Commit**.

---

## Batch 1 — Driver Data-Path & Kernel Safety (`openuwf-driver`, Specs 05–07, 11)

- [x] **A-01 (Critical): `SwapExtentTable` recycled-LBA corruption on write/evict error** *(Resolved via `SwapAlloc` + `rollback_alloc` + regression test)*
  - *Files:* `crates/openuwf-driver/src/cache.rs`
  - *Issue:* `allocate_block()` pops from `free_blocks` without bumping `next_free_virtual_block`, yet `write_block()` / `evict_tier1_block_to_tier2()` call `next_free_virtual_block.saturating_sub(1)` on `disk_writer` error, leaking the recycled LBA and shifting `next_free_virtual_block` onto a live block.
  - *Fix:* Track whether `allocate_block()` popped from `free_blocks` vs bumped `next_free_virtual_block` (e.g. `SwapAlloc { physical_lba, from_free_list }`) and add `rollback_alloc(alloc)` returning recycled LBAs to `free_blocks` or decrementing `next_free_virtual_block` accurately.

- [x] **A-02 (Critical/High): Wire `TRIM`/`UNMAP` into `dispatch_volume_filter` + inward 4 KB rounding** *(Resolved via `dispatch_volume_device_control` / `dispatch_volume_filter_with_ioctl` DSM parser + inward 4 KB rounding + tests)*
  - *Files:* `crates/openuwf-driver/src/dispatch.rs`, `docs/specs/11-protection-modes-and-driver-optimizations.md`
  - *Issue:* `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` is unreferenced in `dispatch_volume_filter`; `dispatch_volume_trim` rounds sub-4KB TRIM outward (`starting_lba / 8 .. end_lba.div_ceil(8)`), destroying untrimmed sectors in boundary 4 KB blocks.
  - *Fix:* Route `IrpMajorFunction::DeviceControl` TRIM ranges through `dispatch_volume_trim`; reclaim only fully covered blocks (`starting_lba.div_ceil(8) .. end_lba / 8`).

- [x] **A-03 (Critical): Fix `dispatch_volume_filter` `Power` suppression, `Write` bounds/information, `Read` `&self`, and `to_byte_offset` overflow** *(Resolved via `dispatch_volume_power`, Write bounds/length validation, `&self` `dispatch_volume_read` + `AtomicU64` read counters, `checked_to_byte_offset`, and 4 TDD regression tests)*
  - *Files:* `crates/openuwf-driver/src/dispatch.rs`, `crates/openuwf-driver/src/cache.rs`, `crates/openuwf-driver/src/device.rs`, `crates/openuwf-driver/src/radix.rs`, `docs/specs/05-driver-ram-overlay-poc.md`, `docs/specs/06-hybrid-overlay-and-boot-immutability.md`
  - *Issue:* `Power` rejects all Power IRPs (S3/S5/QueryPower) when `Frozen`; `Write` panics on `buffer.len() < total_bytes` and reports `buffer.len()` instead of `total_bytes`; `Read` requires `&mut VolumeFilterExtension` because telemetry counters are plain `u64`; `SectorLba::to_byte_offset` uses unchecked `* 512`.
  - *Fix:* Pass/model `(minor_function, system_power_state)` or explicit power-action check; validate `extents.is_empty()` / `buffer.len() < total_bytes` on `Write`; use `checked_mul` in `to_byte_offset`; switch read telemetry counters to `AtomicU64` where appropriate.

- [x] **A-04 (High): Fix `ControlDeviceExtension::update_superblock`, `ShardedOverlayMap::clear()` lock race, and `write_partial` TOCTOU** *(Resolved via `is_active != 0 || thaw_reboots_remaining == 1`, all-shard locked `clear()` + locked-insert bitmap mark, `update_existing_partial`, and 3 regression tests)*
  - *Files:* `crates/openuwf-driver/src/device.rs`, `crates/openuwf-driver/src/sharded_map.rs`, `crates/openuwf-driver/src/cache.rs`, `docs/specs/06-hybrid-overlay-and-boot-immutability.md`, `docs/specs/07-lockfree-adaptive-radix-overlay.md`, `docs/specs/11-protection-modes-and-driver-optimizations.md`
  - *Issue:* `update_superblock` sets `next_boot_active = thaw_reboots_remaining <= 1` (wrong when `is_active == 0 && thaw_reboots_remaining == 0`); `ShardedOverlayMap::clear()` resets `dirty_bitmap` outside shard locks; `write_partial` drops shard lock between `lookup_copy` and `upsert_ram_or_disk` (dropping updates if block evicted to Tier 2 concurrently).
  - *Fix:* Fix `update_superblock` (`next_boot_active = sb.is_active != 0 || sb.thaw_reboots_remaining == 1`); hold all shard guards or clear bitmap atomically per shard inside lock; pass real Tier 2 updater / hold exclusive shard lock in `write_partial`.

- [x] **A-05 (Critical/High): Quarantining/fixing `RadixTree` concurrency & `ShardedOverlayMap` IRQL/I/O hazards + 4-point `// SAFETY:` audit** *(Resolved: `RadixTree` deprecated/quarantined with leaf-overwrite SMR retirement and zero kernel SIMD; `ShardedOverlayMap` executes all disk I/O callbacks outside `EX_SPIN_LOCK` using per-slot generation CAS; `entry::DEVICE_OBJECT` aligned with x64 `wdm.h`; 4-point `// SAFETY:` comments & unaligned reads verified across all driver files + tests)*
  - *Files:* `crates/openuwf-driver/src/{radix,sharded_map,dispatch,entry,cache,lib}.rs`, `crates/openuwf-driver/tests/{data_structures,overlay,dispatch,boot_and_filter}.rs`, `docs/specs/{05-driver-ram-overlay-poc,07-lockfree-adaptive-radix-overlay}.md`

---

## Batch 2 — Security, Auth, Fleet Crypto & Service Lifecycle (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`)

- [x] **A-06 (Critical): `PskAead` random 96-bit nonces (`getrandom`), domain-bound AAD, HMAC-SHA256 verifier, fail-closed `OUWF_FLEET_KEY`** *(Resolved via `getrandom` 96-bit nonces, versioned `key_id || issued_at_utc` AAD + REQ/RES domain separation, RFC 2104 HMAC-SHA256 verified against RFC 4231 vectors, fail-closed empty key checks, `Mtls`-scoped `authorize_client`, and `Disabled` listener suppression)*
  - *Files:* `Cargo.toml`, `crates/openuwf-ctl/{Cargo.toml,src/fleet.rs,tests/fleet/*}`, `crates/openuwf-service/{Cargo.toml,src/telemetry/mod.rs,src/service.rs,tests/*}`, `crates/openuwf-protocol/src/config.rs`, `docs/specs/10-fleet-telemetry-and-remote-management.md`

- [x] **A-07 (Critical/High): Fix `extract_cert_identity` ASN.1 Subject CN parsing, `ReplayGuard` cap, bounded `read_line`, and CLI UDP port/multicast defaults** *(Resolved via strict DER `TBSCertificate -> subject` parser, `max_future_skew_seconds` + fail-closed `max_tracked_nonces`, `read_bounded_line` on client & server TCP/mTLS streams, unified `239.255.79.85:9876` defaults across CLI/deploy/docs, and 5 TDD tests)*
  - *Files:* `crates/openuwf-service/src/{lib.rs,service.rs,telemetry/mod.rs}`, `crates/openuwf-ctl/src/{cli,fleet}.rs`, `crates/openuwf-protocol/src/config.rs`, `deploy/config*.toml`, `docs/admin-guide.md`, `docs/specs/10-fleet-telemetry-and-remote-management.md`

- [x] **A-08 (Critical/High): Lockdown security (`break_glass_secret` placeholder, `Wfp` whitelist bypass & IPv6/QUIC DoH, `Ctrl+Shift+Esc`, `release()` token, `ProfileRepository` traversal)** *(Resolved: removed placeholder `break_glass_secret` defaults & rejected placeholders in `SessionPolicy::validate`, enforced token verification in `release()`, scoped `BlockAllExceptWhitelist` ports to allowed subnets + IPv4/IPv6 TCP+UDP DoH/DoT + strict CIDR validation + case-insensitive `https://` strip, blocked `Ctrl+Shift+Esc`, refused symlinks in `DefaultWorkspaceManager`, jailed `ProfileRepository::load_profile`, honored `thaw_space.auto_mount == false`, and added 5 TDD tests)*
  - *Files:* `deploy/profiles/*.toml`, `docs/admin-guide.md`, `crates/openuwf-protocol/src/lockdown/session.rs`, `crates/openuwf-service/src/{config_store,service}.rs`, `crates/openuwf-service/src/lockdown/{coordinator,wfp,desktop,workspace}.rs`, `docs/specs/{09-workstation-lockdown-framework,11-protection-modes-and-driver-optimizations}.md`

- [x] **A-09 (Critical/High): Service/IPC Authentication parity (`AuthChallenge`/`AuthResponse` or PBKDF2/Argon2id, non-empty verifier fail-closed, `allow_elevated_admin_bypass`)** *(Resolved: added pure-Rust `openuwf_protocol::auth` RFC 8018 PBKDF2-HMAC-SHA256 + RFC 2104 HMAC-SHA256 challenge-response primitives, replaced unsalted `IpcRequest::Authenticate` with `RequestAuthChallenge`/`IpcResponse::AuthChallenge`/`AuthResponse`, enforced CSPRNG nonces/tokens with single-use challenge consumption, fail-closed unconfigured verifier rejection, `allow_elevated_admin_bypass` via `dispatch_with_elevation`, wired `AuthConfig.passphrase_hash` in `OpenUwfService::new`, updated `ouwfctl`/`openuwf-ui`, and verified with RFC 7914 + TDD tests)*
  - *Files:* `docs/specs/{01-protocol-and-configuration,02-cli-ouwfctl,04-win32-ui-winsafe}.md`, `.agents/{coding_standards,overview}.md`, `crates/openuwf-protocol/{Cargo.toml,src/{auth,config,ipc,lib}.rs,tests/*}`, `crates/openuwf-service/src/{service,dispatcher}.rs`, `crates/openuwf-ctl/src/executor.rs`, `crates/openuwf-ui/src/state.rs`

---

## Batch 3 — Build, CI, Fuzzing, PowerShell & Windows UI Compile Fixes

- [x] **A-10 (Critical): Fix `fuzz_ipc_framing.rs` compile failure, `fuzz_block_extents.rs` allocation abort, and add `cargo clippy` to CI** *(Resolved: rewrote `fuzz_ipc_framing.rs` against `decode_header`/`decode_payload`/`OUWF_IPC_FRAME_HEADER_SIZE`, bounded `calculate_block_extents` by `MAX_EXTENT_SECTORS = 131_072` (64 MiB) + updated `fuzz_block_extents.rs` to test both unbounded OOM safety and bounded splitting, added `cargo clippy` steps for user-mode workspace and `openuwf-driver` in `.github/workflows/ci.yml`, and verified with regression tests)*
  - *Files:* `fuzz/fuzz_targets/{fuzz_ipc_framing,fuzz_block_extents}.rs`, `fuzz/Cargo.toml`, `.github/workflows/ci.yml`, `crates/openuwf-driver/src/{radix,lib}.rs`, `docs/specs/05-driver-ram-overlay-poc.md`

- [x] **A-11 (Critical): Fix `openuwf-ui/src/window.rs` `winsafe 0.0.29` compile errors under `#[cfg(windows)]` + `ActiveTab::ClassroomExam` rename** *(Resolved: verified against cached `winsafe 0.0.29` API — replaced unsafe `from_raw` with safe `co::MOD`/`co::VK` helpers preserving `#![forbid(unsafe_code)]`, replaced nonexistent `wm_hotkey` with `wm(co::WM::HOTKEY, ...)` summoning/focusing `HWND`, fixed `wm_destroy` return `Ok(())` and `winsafe::PostQuitMessage(0)`, honored `stealth_mode`/`--show` + config validation, renamed `ActiveTab::ClassroomExam` to `ActiveTab::WorkstationLockdown`, and updated Spec 04)*
  - *Files:* `crates/openuwf-ui/src/{window,state,main}.rs`, `crates/openuwf-ui/tests/state.rs`, `docs/specs/04-win32-ui-winsafe.md`

- [x] **A-12 (Critical/High): Fix `scripts/powershell/OpenUWF/OpenUWF.psm1` PS 5.1 JSON bug, `$args` shadowing, `Install-OpenUwf.ps1` CWD/ACL gaps, and `openuwf.inf` `UpperFilters` notes** *(Resolved: joined `$raw` array lines prior to `ConvertFrom-Json` + StrictMode `PSObject.Properties` checks + renamed `$args` to `$cmdArgs` + optional `-Passphrase` stdin piping in `OpenUWF.psm1`; anchored `Install-OpenUwf.ps1` via `$PSScriptRoot` and enforced restrictive SID-based `icacls.exe` ACLs on `$DataDir` & `$InstallDir`; added `$LASTEXITCODE`/param checks in `Enable-TestLab.ps1`; documented `StorageVolume\UpperFilters` append & pre-uninstall removal rules in `deploy/openuwf.inf`, `deploy/README.md`, and Spec 06)*
  - *Files:* `scripts/powershell/OpenUWF/OpenUWF.psm1`, `scripts/powershell/{Install-OpenUwf,Enable-TestLab}.ps1`, `deploy/{openuwf.inf,README.md}`, `docs/specs/06-hybrid-overlay-and-boot-immutability.md`, `crates/openuwf-ctl/tests/fleet/deploy_validation.rs`

---

## Batch 4 — Spec, Docs, Crate README & Code Quality Alignment

- [x] **A-13 (High): Sync Specs 01, 02, 04, 06, 08, 09, 10 with actual codebase** *(Resolved: audited and synchronized all 7 specs against current Rust types, field names, defaults, error messages, IPC/WMI contracts, IOCTL layouts, and CLI behavior; explicitly separated host/mock v0.1 behavior from `A-15` cleanup items and `[Deferred: Batch 5 / R-03 & R-04]` native Windows/WDK adapters)*
  - *Files:* `docs/specs/{01-protocol-and-configuration,02-cli-ouwfctl,04-win32-ui-winsafe,06-hybrid-overlay-and-boot-immutability,08-decoupled-wmi-provider,09-workstation-lockdown-framework,10-fleet-telemetry-and-remote-management}.md`, `.agents/overview.md`

- [x] **A-14 (High/Medium): Fix broken README links, `docs/admin-guide.md` broken TOML/WMI examples, deploy unknown fields (`[maintenance].enabled`, `version`, `block_screen_capture_devices`), and `risk-register.md` / `roadmap.md` metrics** *(Resolved: fixed broken relative spec links in `openuwf-driver`/`openuwf-service` READMEs, aligned README/guide module & CLI references, removed unknown TOML keys across `deploy/*.toml` & `deploy/profiles/*.toml`, repaired `docs/admin-guide.md` TOML backslash literals/required fields/auth/WMI `-InputObject` examples, updated `docs/testing-guide.md` & `docs/branding.md`, reconciled `.agents/roadmap.md` & `docs/risk-register.md` (`16,227` src LOC, `12,096` test LOC, `10` `#[cfg(windows)]` attributes), and added strict zero-unknown-key + `admin-guide.md` TOML validation assertions)*
  - *Files:* `crates/{openuwf-driver,openuwf-service,openuwf-ctl}/README.md`, `README.md`, `docs/{admin-guide,developer-guide,testing-guide,risk-register,branding}.md`, `.agents/roadmap.md`, `deploy/{README.md,config*.toml,profiles/*.toml}`, `crates/openuwf-ctl/tests/fleet/deploy_validation.rs`

- [x] **A-15 (High): Eliminate production `.unwrap()` calls (~89 in `openuwf-service` & `openuwf-ui`) and clean up WMI `OpenUwfWmiDispatcher` mismatches** *(Resolved: eliminated all 99 production `.unwrap()` lock calls across `openuwf-service` and `openuwf-ui` via typed poisoned-lock error helpers and safe `lock_unpoisoned`/`lock_checked` guards, confirmed 0 `.unwrap(`/`.expect(` across all 4 user-mode crates, fixed `ResetSettings` volume unprotection, routed `CommitFileDeletion` through `WriteFilterBackend::commit_file_deletion`, enforced fail-closed `WBEM_E_FAILED` when lockdown coordinator is unattached, parsed JSON/TOML/`ProfileRepository` payloads cleanly, tightened `CurrentSession=` & `DriveLetter` validation, and added WMI + poisoned-lock TDD tests)*
  - *Files:* `crates/openuwf-service/src/{backend/mod.rs,dispatcher.rs,wmi/mod.rs,lockdown/*.rs}`, `crates/openuwf-ui/src/state.rs`, `crates/openuwf-service/tests/wmi.rs`, `crates/openuwf-ui/tests/state.rs`, `docs/specs/08-decoupled-wmi-provider.md`

---

## Batch 5 — Windows / WDK Native Target (Requires Windows / WDK / VM — `R-03` & `R-04`)

- [x] **A-16a (Critical — R-03, Portable Layer): Specify Win32 FFI adapters (`docs/specs/12-win32-ffi-and-service-adapters.md`) and implement host-verified `OpenUwfDriverBackend` (`DriverIoctlTransport`), dual-pipe `IpcPipeServer` framing & telemetry privilege isolation, `transact_over_stream`, `ServiceBackendKind::Driver`, and Home/Pro SKU Update task planning (`WaaSMedicSvc`, `UpdateOrchestrator`)** *(Resolved on Linux host; portable adapters verified without `unsafe` under `#![forbid(unsafe_code)]`)*
  - *Files:* `docs/specs/12-win32-ffi-and-service-adapters.md`, `crates/openuwf-service/src/{backend/driver.rs,backend/mod.rs,ipc_server.rs,lib.rs,service.rs,lockdown/update.rs,lockdown/mod.rs}`, `crates/openuwf-ctl/src/transport.rs`, `crates/openuwf-service/tests/{backend/driver_backend.rs,ipc/pipe_server.rs,lockdown/updates.rs}`
- [ ] **A-16b (Critical — R-03, Requires Windows SDK / CI / VM): Implement `openuwf-win32` `#[cfg(windows)]` FFI shims (`CreateFileW`/`DeviceIoControl`, Named Pipe SDDL/impersonation, `VirtDisk.dll`, `IWbemDecoupledRegistrar`, WFP/SetupAPI/SCM/Shell, `InitiateSystemShutdownExW`) and verify via `windows-build` CI & Windows VM**
  - [x] **A-16b.1:** `power.rs` (`SetThreadExecutionState`, `InitiateSystemShutdownExW` + `SE_SHUTDOWN_NAME`) and `ioctl.rs` (`Win32DeviceHandle`, `FsctlRetrievalPointers` / `FSCTL_GET_RETRIEVAL_POINTERS`) + safe `openuwf-service` adapters (`Win32DriverIoctlTransport`, `OpenUwfService::new_win32_driver`, `OverlayWatchdog::trigger_critical_reboot`, `Win32ThawSpaceManager::query_file_lba_extents`); host unit/parser tests pass on Linux, Windows target compilation pending `windows-build` CI.
  - [x] **A-16b.2:** `pipe.rs` (`Win32NamedPipeListener`/`Win32NamedPipeConnection` SDDL + `ImpersonateNamedPipeClient`/`RevertToSelf`/`CheckTokenMembership`, `Win32NamedPipeClient` `WaitNamedPipeW`) + safe `IpcPipeServer` and `openuwf-ctl` `NamedPipeTransport` wiring; host contracts verified on Linux, Windows loopback/SDDL test pending `windows-build` CI.
  - [x] **A-16b.3:** `vhd.rs` (`VirtualDiskHandle` wrapping `VirtDisk.dll` `CreateVirtualDisk`/`OpenVirtualDisk`/`AttachVirtualDisk`/`DetachVirtualDisk`/`GetVirtualDiskPhysicalPath` for Fixed `.vhdx`) wired into `Win32ThawSpaceManager`; `openuwf-win32` passes `--no-deps` clippy cleanly (`-D warnings`), host tests pass on Linux, Windows execution pending `windows-build` CI.
  - [x] **A-16b.4:** `wmi.rs` (`Win32WmiRegistrar` decoupled `IWbemDecoupledRegistrar` + `IWbemProviderInit` + `IWbemServices` COM bridge with `CoImpersonateClient`/`CoRevertToSelf` + `catch_unwind` boundaries) wired to `OpenUwfWmiDispatcher`; `openuwf-win32` passes `--no-deps` clippy cleanly (`-D warnings`), host tests pass on Linux, Windows COM activation pending `windows-build` CI.
  - [x] **A-16b.5:** `lockdown.rs` (WFP dynamic sessions/filters, `CM_Disable_DevNode`/`SetDisplayConfig`, `TerminateProcess`/CPUID, SCM `ChangeServiceConfigW` + HKLM `REG_DWORD`, `EmptyClipboard`/`SetWindowDisplayAffinity`/`WH_KEYBOARD_LL`) wired safely into `openuwf-service` lockdown engines and `openuwf-ui::ApplicationWindow`; `openuwf-win32` passes `--no-deps` clippy cleanly (`-D warnings`), host tests pass on Linux, Windows execution pending `windows-build` CI.
  - [ ] **A-16b.6:** `scm.rs` (`windows-service` SCM dispatcher + `SetConsoleCtrlHandler`) + `windows-build` CI verification.
- [ ] **A-17 (Critical — R-04): Add `wdk-sys`/`cargo-wdk` build plumbing, real `DriverEntry`/`IoCallDriver`/`FltRegisterFilter` IRP handling, 4K A/B superblocks, and validate under `Driver Verifier` in Windows VM**
