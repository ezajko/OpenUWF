# OpenUWF Phased Implementation Plan & Task Checklist

**Author:** Ernedin Zajko <ezajko@root.ba>  

---

> [!NOTE]
> Checkmarks (`[x]`) below track architecture, protocol contracts, and host-verified simulation/test implementations. Native Windows FFI shims (`R-03`, tracked in `docs/audit-remediation.md` `A-16`) and WDK `cargo-wdk` kernel/VM integration (`R-04`, `A-17`) remain open under **Batch 5**.

## Execution Methodology

Every milestone is executed following the **Research -> Specification -> TDD -> Implementation -> Verification -> Atomic Commit** lifecycle.

---

## Milestone 1: Workspace Architecture, Protocol & Native Backend (Weeks 1–3)

### Phase 1.1: Workspace & Shared Protocol
- [x] **Task 1.1.1 (Research & Specification):**
  - Research Win32 IOCTL binary buffering conventions (`METHOD_BUFFERED`).
  - Research `#[no_std]` serialization formats for IPC and IOCTL exchange.
  - Author formal specification: `docs/specs/01-protocol-and-configuration.md`.
- [x] **Task 1.1.2 (Test Design):**
  - Implement comprehensive contract and serialization tests in `crates/openuwf-protocol/tests/`.
- [x] **Task 1.1.3 (Implementation):**
  - Initialize Cargo workspace root (`Cargo.toml`).
  - Implement `crates/openuwf-protocol`:
    - IOCTL codes, device types, and buffer structures (`#[repr(C)]`).
    - Typed configuration structures (`ServiceConfig`, `OverlayConfig`, `AuthConfig`, `WatchdogConfig`, `MaintenanceConfig`).
    - IPC protocol request and response types.
- [x] **Task 1.1.4 (Verification & Commit):**
  - Execute `cargo test`, `cargo fmt`, `cargo clippy`.
  - Atomic Git commit: `feat(protocol): define shared IOCTL contracts and configuration types`.

### Phase 1.2: Command-Line Interface (`ouwfctl`)
- [x] **Task 1.2.1 (Specification & CLI UX):**
  - Author formal specification: `docs/specs/02-cli-ouwfctl.md`.
  - Define command hierarchy, JSON output schemas, and parameter validation.
- [x] **Task 1.2.2 (Test Design & Implementation):**
  - Implement CLI argument parser with `clap`.
  - Implement mock IPC client interface for unit testing without live service.
- [x] **Task 1.2.3 (Verification & Commit):**
  - Atomic Git commit: `feat(ouwfctl): implement administrative CLI argument parser and IPC client`.

### Phase 1.3: Session 0 System Service & Native UWF Backend
- [x] **Task 1.3.1 (Specification):**
  - Author formal specification: `docs/specs/03-service-and-native-backend.md`.
  - Specify `WriteFilterBackend` trait and generic `MaintenanceRunner` hook.
- [x] **Task 1.3.2 (Test Design & Implementation):**
  - Implement `IpcDispatcher` session/auth/lockout logic and `WriteFilterBackend` (`MockWriteFilterBackend` + `NativeMsUwfBackend` scaffold; live Windows Named Pipe server & WMI `root\standardcimv2\embedded` FFI tracked under `A-16`).
  - Implement abstract `MaintenanceRunner` (script trigger).
- [x] **Task 1.3.3 (Verification & Commit):**
  - Atomic Git commit: `feat(service): implement Session 0 service with native UWF backend`.

### Phase 1.4: Native Win32 Administration UI (`openuwf-ui`)
- [x] **Task 1.4.1 (Specification):**
  - Author formal specification: `docs/specs/04-win32-ui-winsafe.md`.
- [x] **Task 1.4.2 (Implementation):**
  - Implement `UiState` / `UiController` and `winsafe` 0.0.29 `WindowMain` stealth hotkey (`Ctrl+Alt+Shift+U`) host scaffold (native 5-tab child controls & tray tracked under `A-16`).
- [x] **Task 1.4.3 (Verification & Commit):**
  - Atomic Git commit: `feat(ui): implement native Win32 administrative GUI with winsafe`.

---

## Milestone 2: `openuwf.sys` RAM-Only Proof-of-Concept Driver (Weeks 4–6)
- [x] **Task 2.1:** Research & specify Volume Upper Filter attachment (`Spec 05`, WDK `.sys` plumbing tracked under `A-17`).
- [ ] **Task 2.2:** Implement WDK driver entry and real FDO device attachment above `partmgr.sys` (`A-17`).
- [x] **Task 2.3:** Implement Tier 1 RAM lookaside cache model with leak-tracked block slots (`ExAllocatePool2` on WDK target `A-17`).
- [x] **Task 2.4:** Implement ephemeral in-memory Radix tree / sharded LBA index for block translation.
- [x] **Task 2.5:** Validate state rollback logic via simulated storage test harnesses (live Hyper-V/QEMU KDNET validation on `D:` tracked under `A-17`).

---

## Milestone 3: Hybrid Overlay & Boot Immutability (Weeks 7–9)
- [x] **Task 3.1:** Implement Tier 2 swap extent allocation & spillover logic (`FSCTL_GET_RETRIEVAL_POINTERS` Win32/WDK plumbing tracked under `A-17`).
- [x] **Task 3.2:** Implement driver spillover and commit simulation (`SL_OVERRIDE_VERIFY_VOLUME` / WDM IRP wiring tracked under `A-17`).
- [ ] **Task 3.3:** Configure live `SERVICE_BOOT_START` `UpperFilters` attachment for system partition (`C:`) (`A-17`).
- [x] **Task 3.4:** Suppress Fast Startup (`HiberbootEnabled = 0`) model & power hibernation IRP suppression logic.
- [x] **Task 3.5:** Implement `OuwfBootSuperblock` Thaw-for-N-Reboots counter state transitions.
- [x] **Task 3.6:** Benchmark Arctic ART (`radix.rs`) and supersede it in active `OverlayCache` paths with `ShardedOverlayMap` (`sharded_map.rs`, ADR-009 / `A-05`) for lock-free I/O outside spinlocks.

---

## Milestone 4: Decoupled WMI Provider (`root\openuwf`) (Weeks 10)
- [x] **Task 4.1:** Author formal specification `docs/specs/08-decoupled-wmi-provider.md`.
- [x] **Task 4.2:** Author MOF schema `mof/openuwf.mof` for `root\openuwf` matching `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, and `OpenUWF_Lockdown`.
- [x] **Task 4.3:** Implement pure Rust `OpenUwfWmiDispatcher` in `openuwf-service` (COM `IWbemDecoupledRegistrar` / `IWbemProviderInit` / `IWbemServices` FFI tracked under `A-16`).
- [ ] **Task 4.4:** Verify live Windows PowerShell CIM/WMI queries (`Get-CimInstance`, `Invoke-CimMethod`) against `OpenUWFService.exe` (`A-16`).

---

## Milestone 5: Workstation Lockdown & Containment Framework (Weeks 11)
- [x] **Task 5.1 (Research & Specification):**
  - Author formal specification: `docs/specs/09-workstation-lockdown-framework.md`.
  - Document ADR-012 in `.agents/overview.md`.
- [x] **Task 5.2 (Abstractions & Typed Contracts):**
  - Implement typed `LockdownProfile` configuration models and subdomain contracts in `crates/openuwf-protocol/src/lockdown/`.
  - Implement comprehensive serialization and boundary unit tests (TDD).
- [x] **Task 5.3 (Engine Traits & Coordinator State Machine):**
  - Implement engine traits and `StandardLockdownCoordinator` state machine in `crates/openuwf-service/src/lockdown/`.
  - Implement mock engine harness and state transition tests.
- [x] **Task 5.4 (WFP Layer 3/4 Network Containment Engine):**
  - Implement pure Rust WFP rule compiler, LMS whitelist, DoH/DoT suppression, and LAN lateral isolation in `openuwf-service` (Win32 `fwpmu.dll` FFI tracked under `A-16`).
- [x] **Task 5.5 (Peripheral & Hardware Policy Engine):**
  - Implement PnP `USBSTOR` policy engine, device ID black/whitelists, display topology guard, and Bluetooth/spooler suppression (SetupAPI FFI tracked under `A-16`).
- [x] **Task 5.6 (Process Sentinel & Desktop Shell Containment):**
  - Implement process policy evaluation, anti-VM containment rules, hotkey/clipboard/watermark logic (live Win32 `WH_KEYBOARD_LL` & process termination FFI tracked under `A-16`).
- [x] **Task 5.7 (Environment Guard & Workspace Ingress/Egress):**
  - Implement host audio/power policy engines (`openuwf-win32/src/power.rs`), symlink-safe scratchpad manager, and Windows Update policy controller (Core Audio & SCM/task FFI tracked under `A-16`).
- [x] **Task 5.8 (Management Interfaces):**
  - Implement `ouwfctl lock` CLI commands, IPC contracts, and `OpenUWF_Lockdown` WMI dispatcher.

---

## Milestone 6: Fleet Telemetry, Driver Signing & Packaging (Weeks 12–14)
- [x] **Task 6.1:** Implement `PskAead` (`ChaCha20-Poly1305`) + `rustls` mTLS 1.3 + HMAC-SHA256 telemetry/remote execution server and UDP discovery beacon.
- [x] **Task 6.2:** Build GitHub Actions CI pipeline for reproducible compilation (`.github/workflows/ci.yml` + `clippy` + `cargo-llvm-cov` + `fuzz/` smoke check).
- [ ] **Task 6.3:** Configure SignPath Foundation attestation signing for Microsoft Hardware Dev Center.
- [ ] **Task 6.4:** Create WiX MSI installation package.
