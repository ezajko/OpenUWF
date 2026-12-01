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
  - *Files:* `crates/openuwf-driver/src/{radix,sharded_map,dispatch,entry,cache,lib}.rs`, `crates/openuwf-driver/tests/{edge_cases_tests,hybrid_boot_immutability,arctic_art_tests}.rs`, `docs/specs/{05-driver-ram-overlay-poc,07-lockfree-adaptive-radix-overlay}.md`

---

## Batch 2 — Security, Auth, Fleet Crypto & Service Lifecycle (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`)

- [ ] **A-06 (Critical): `PskAead` random 96-bit nonces (`getrandom`), domain-bound AAD, HMAC-SHA256 verifier, fail-closed `OUWF_FLEET_KEY`**
  - *Files:* `crates/openuwf-ctl/src/fleet.rs`, `crates/openuwf-service/src/telemetry/mod.rs`, `crates/openuwf-service/src/service.rs`, `crates/openuwf-protocol/src/config.rs`, `docs/specs/10-fleet-telemetry-and-remote-management.md`
  - *Issue:* `(nanos as u32) || seq` wraps every 4.29s and collides across CLI/service restarts; `KeyedSha256Verifier` uses prefix-SHA256 and silently defaults to `b""` if `OUWF_FLEET_KEY` is unset; `MtlsConfig::default()` (`require_client_cert: true`) rejects `PskAead`; `Disabled` opens cleartext TCP listener; `PskAead` uses static AAD instead of Spec 10 AAD.
  - *Fix:* Use 96-bit `getrandom` nonces; reject empty fleet keys / `authorize_client` only for `Mtls`; replace prefix-SHA256 with RFC 2104 HMAC-SHA256; do not bind TCP listener in `Disabled` mode (except explicit loopback test API); align AAD with Spec 10.

- [ ] **A-07 (Critical/High): Fix `extract_cert_identity` ASN.1 Subject CN parsing, `ReplayGuard` cap, bounded `read_line`, and CLI UDP port/multicast defaults**
  - *Files:* `crates/openuwf-service/src/telemetry/mod.rs`, `crates/openuwf-ctl/src/{cli,fleet,executor}.rs`, `crates/openuwf-protocol/src/config.rs`, `deploy/config*.toml`, `docs/admin-guide.md`
  - *Issue:* `extract_cert_identity` raw byte scanner overwrites Subject CN with matching OID bytes in later extensions; `ReplayGuard` has no `MAX_TRACKED_NONCES` cap and doubles skew window into the future; TCP/mTLS `read_line` is unbounded; `ouwfctl fleet discover` defaults (`239.255.77.88:9555`) mismatch `TelemetryConfig::default()` (`239.255.79.85:9876`).

- [ ] **A-08 (Critical/High): Lockdown security (`break_glass_secret` placeholder, `Wfp` whitelist bypass & IPv6/QUIC DoH, `Ctrl+Shift+Esc`, `release()` token, `ProfileRepository` traversal)**
  - *Files:* `deploy/profiles/*.toml`, `crates/openuwf-service/src/lockdown/{coordinator,wfp,desktop,process,workspace,update,peripheral}.rs`, `crates/openuwf-service/src/config_store.rs`, `crates/openuwf-service/src/service.rs`, `crates/openuwf-protocol/src/lockdown/`
  - *Issue:* All shipped profiles accept literal `"replace_with_sha256_hex_digest"` for break-glass unlock; `release(_auth_token)` ignores token; `wfp.rs` `allowed_port_rules` (`443`) bypasses IP whitelisting, lacks IPv6/UDP DoH blocks, silently drops invalid CIDRs, and strips `https://` case-sensitively; `desktop.rs` misses `Ctrl+Shift+Esc`; `DefaultWorkspaceManager` follows symlinks; `ProfileRepository::load_profile` permits path traversal; `prepare_thaw_space` ignores `auto_mount == false`.

- [ ] **A-09 (Critical/High): Service/IPC Authentication parity (`AuthChallenge`/`AuthResponse` or PBKDF2/Argon2id, non-empty verifier fail-closed, `allow_elevated_admin_bypass`)**
  - *Files:* `docs/specs/01-protocol-and-configuration.md`, `docs/specs/02-cli-ouwfctl.md`, `.agents/coding_standards.md`, `crates/openuwf-service/src/{service,dispatcher}.rs`, `crates/openuwf-ctl/src/executor.rs`, `crates/openuwf-ui/src/state.rs`
  - *Issue:* Spec 01 §7 prohibits unsalted client-side SHA-256 and mandates salted challenge-response (`AuthChallenge`/`AuthResponse`), whereas code skips auth when `configured_passphrase_hash == None` and uses unsalted SHA-256; `allow_elevated_admin_bypass` is unread.

---

## Batch 3 — Build, CI, Fuzzing, PowerShell & Windows UI Compile Fixes

- [ ] **A-10 (Critical): Fix `fuzz_ipc_framing.rs` compile failure, `fuzz_block_extents.rs` allocation abort, and add `cargo clippy` to CI**
  - *Files:* `fuzz/fuzz_targets/{fuzz_ipc_framing,fuzz_block_extents}.rs`, `fuzz/Cargo.toml`, `.github/workflows/ci.yml`

- [ ] **A-11 (Critical): Fix `openuwf-ui/src/window.rs` `winsafe 0.0.29` compile errors under `#[cfg(windows)]` + `ActiveTab::ClassroomExam` rename**
  - *Files:* `crates/openuwf-ui/src/{window,state,main,config}.rs`, `docs/specs/04-win32-ui-winsafe.md`

- [ ] **A-12 (Critical/High): Fix `scripts/powershell/OpenUWF/OpenUWF.psm1` PS 5.1 JSON bug, `$args` shadowing, `Install-OpenUwf.ps1` CWD/ACL gaps, and `openuwf.inf` `UpperFilters` notes**
  - *Files:* `scripts/powershell/OpenUWF/OpenUWF.psm1`, `scripts/powershell/Install-OpenUwf.ps1`, `scripts/powershell/Enable-TestLab.ps1`, `deploy/openuwf.inf`

---

## Batch 4 — Spec, Docs, Crate README & Code Quality Alignment

- [ ] **A-13 (High): Sync Specs 01, 02, 04, 06, 08, 09, 10 with actual codebase**
  - *Files:* `docs/specs/01-protocol-and-configuration.md`, `02-cli-ouwfctl.md`, `04-win32-ui-winsafe.md`, `06-hybrid-overlay-and-boot-immutability.md`, `08-decoupled-wmi-provider.md`, `09-workstation-lockdown-framework.md`, `10-fleet-telemetry-and-remote-management.md`

- [ ] **A-14 (High/Medium): Fix broken README links, `docs/admin-guide.md` broken TOML/WMI examples, deploy unknown fields (`[maintenance].enabled`, `version`, `block_screen_capture_devices`), and `risk-register.md` / `roadmap.md` metrics**
  - *Files:* `crates/{openuwf-driver,openuwf-service,openuwf-ctl}/README.md`, `README.md`, `docs/{admin-guide,developer-guide,testing-guide,risk-register,branding}.md`, `.agents/roadmap.md`, `deploy/{README.md,config*.toml,profiles/*.toml}`

- [ ] **A-15 (High): Eliminate production `.unwrap()` calls (~89 in `openuwf-service` & `openuwf-ui`) and clean up WMI `OpenUwfWmiDispatcher` mismatches**
  - *Files:* `crates/openuwf-service/src/**`, `crates/openuwf-ui/src/state.rs`, `mof/openuwf.mof`

---

## Batch 5 — Windows / WDK Native Target (Requires Windows / WDK / VM — `R-03` & `R-04`)

- [ ] **A-16 (Critical — R-03): Implement `openuwf-win32` FFI shims, `OpenUwfDriverBackend`, Named Pipe Server + ACLs, `Win32ThawSpaceManager`, `IWbemDecoupledRegistrar`, WFP/SetupAPI/SCM/Shell adapters**
- [ ] **A-17 (Critical — R-04): Add `wdk-sys`/`cargo-wdk` build plumbing, real `DriverEntry`/`IoCallDriver`/`FltRegisterFilter` IRP handling, 4K A/B superblocks, and validate under `Driver Verifier` in Windows VM**
