# OpenUWF Phased Implementation Plan & Task Checklist

**Author:** Ernedin Zajko <ezajko@root.ba>  

---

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
    - Typed configuration structures (`ServiceConfig`, `OverlayConfig`, `IpcConfig`).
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
  - Implement Named Pipe IPC server with DACL security enforcement.
  - Implement `NativeMsUwfBackend` querying `root\standardcimv2\embedded`.
  - Implement abstract `MaintenanceRunner` (script trigger).
- [x] **Task 1.3.3 (Verification & Commit):**
  - Atomic Git commit: `feat(service): implement Session 0 service with native UWF backend`.

### Phase 1.4: Native Win32 Administration UI (`OpenUWF-UI`)
- [x] **Task 1.4.1 (Specification):**
  - Author formal specification: `docs/specs/04-win32-ui-winsafe.md`.
- [x] **Task 1.4.2 (Implementation):**
  - Implement `winsafe` native dialogs, stealth hotkey (`Ctrl+Alt+Shift+U`), and IPC client.
- [x] **Task 1.4.3 (Verification & Commit):**
  - Atomic Git commit: `feat(ui): implement native Win32 administrative GUI with winsafe`.

---

## Milestone 2: `openuwf.sys` RAM-Only Proof-of-Concept Driver (Weeks 4–6)
- [x] **Task 2.1:** Research & specify Volume Upper Filter attachment in Rust with `cargo-wdk`.
- [x] **Task 2.2:** Implement driver entry, FDO device attachment above `partmgr.sys`.
- [x] **Task 2.3:** Implement Tier 1 RAM lookaside cache with `ExAllocatePool2` (Non-Paged Pool).
- [x] **Task 2.4:** Implement ephemeral in-memory Radix tree for LBA translation.
- [x] **Task 2.5:** Validate state rollback on test partition (`D:`) via Hyper-V/KDNET debugging & simulated storage test harnesses.

---

## Milestone 3: Hybrid Overlay & Boot Immuntability (Weeks 7–9)
- [x] **Task 3.1:** Implement Tier 2 swap file creation and cluster querying via `FSCTL_GET_RETRIEVAL_POINTERS`.
- [x] **Task 3.2:** Implement driver spillover logic bypassing NTFS via `SL_OVERRIDE_VERIFY_VOLUME`.
- [x] **Task 3.3:** Configure `SERVICE_BOOT_START` attachment for system partition (`C:`).
- [x] **Task 3.4:** Suppress Fast Startup (`HiberbootEnabled = 0`) and intercept power hibernation IRPs.
- [x] **Task 3.5:** Implement Thaw-for-N-Reboots counter persistence.
- [x] **Task 3.6:** Upgrade in-memory translation engine to Lock-Free Adaptive Radix Tree (Arctic architecture, Spec 07) for high-IOPS NVMe scaling and sparse 64-bit LBA indexing.

---

## Milestone 4: Decoupled WMI Provider (`root\openuwf`) (Weeks 10)
- [x] **Task 4.1:** Author formal specification `docs/specs/08-decoupled-wmi-provider.md`.
- [x] **Task 4.2:** Compile MOF schema `mof/openuwf.mof` for `root\openuwf` matching `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`.
- [x] **Task 4.3:** Implement pure Rust Decoupled WMI Provider in `openuwf-service` via `IWbemDecoupledRegistrar`, `IWbemProviderInit`, and `IWbemServices`.
- [x] **Task 4.4:** Verify PowerShell CIM/WMI queries (`Get-CimInstance`, `Invoke-CimMethod`).

---

## Milestone 5: Workstation Lockdown & Containment Framework (Weeks 11)
- [x] **Task 5.1 (Research & Specification):**
  - Author formal specification: `docs/specs/09-workstation-lockdown-framework.md`.
  - Document ADR-012 in `.agents/overview.md`.
- [x] **Task 5.2 (Abstractions & Typed Contracts):**
  - Implement typed `LockdownProfile` configuration models and subdomain contracts in `crates/openuwf-protocol/src/lockdown/`.
  - Implement comprehensive serialization and boundary unit tests (TDD).
- [x] **Task 5.3 (Engine Traits & Coordinator State Machine):**
  - Implement engine traits and `LockdownCoordinator` state machine in `crates/openuwf-service/src/lockdown/`.
  - Implement mock engine harness and state transition tests.
- [x] **Task 5.4 (WFP Layer 3/4 Network Containment Engine):**
  - Implement pure Rust WFP firewall, LMS whitelist, DoH/DoT suppression, and LAN lateral isolation in `openuwf-service`.
- [x] **Task 5.5 (Peripheral & Hardware Policy Engine):**
  - Implement PnP `USBSTOR` blocking, device ID black/whitelists, display topology guard, and Bluetooth/spooler suppression.
- [x] **Task 5.6 (Process Sentinel & Desktop Shell Containment):**
  - Implement process creation watcher, anti-VM (WSL/Hyper-V) containment, `WH_KEYBOARD_LL` hook, and system policy enforcement.
- [x] **Task 5.7 (Environment Guard & Workspace Ingress/Egress):**
  - Implement Core Audio mic muting, power/sleep suppression, ephemeral scratchpad manager with archive submission, and Windows Update containment.
- [x] **Task 5.8 (Management Interfaces):**
  - Implement `ouwfctl lock` CLI commands, IPC contracts, and `OpenUWF_Lockdown` WMI class.

---

## Milestone 6: Fleet Telemetry, Driver Signing & Packaging (Weeks 12–14)
- [x] **Task 6.1:** Implement mTLS 1.3 telemetry & remote execution server (using pure Rust `rustls` / pluggable TLS+HMAC) and UDP discovery beacon.
- [ ] **Task 6.2:** Build GitHub Actions CI pipeline for reproducible compilation.
- [ ] **Task 6.3:** Configure SignPath Foundation attestation signing for Microsoft Hardware Dev Center.
- [ ] **Task 6.4:** Create WiX MSI installation package.
