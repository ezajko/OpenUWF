# OpenUWF Phased Roadmap & Work Breakdown

**Author:** Ernedin Zajko <ezajko@root.ba>  

---

## Phase Overview

```
M1: Protocol, IPC & Service Foundation (Native Backend + Win32 UI + CLI)
  │
  ▼
M2: openuwf.sys RAM-Only PoC Driver (Volume Upper Filter)
  │
  ▼
M3: Hybrid Overlay (RAM + Disk Swap) & Boot-Start Immuntability
  │
  ▼
M4: WMI Decoupled Provider & Classroom / Exam Lockdown Engine
  │
  ▼
M5: Fleet Management, Driver Signing & Final Packaging
```

---

## Milestone 1: Foundation & Native UWF Backend (Current Focus)
- [ ] Initialize Cargo workspace (`Cargo.toml`) with member crates.
- [ ] Define `openuwf-protocol` crate (`#[no_std]` shared data structures, IOCTL codes, IPC commands).
- [ ] Implement `openuwf-service` skeleton:
  - Windows Service lifecycle (`ServiceMain`, control handler).
  - Named Pipe IPC server (`\\.\pipe\OpenUWF_IPC`) with Administrator DACL.
  - Abstract `WriteFilterBackend` trait.
  - `NativeMsUwfBackend` calling Microsoft's native WMI provider (`root\standardcimv2\embedded`).
  - Abstracted `MaintenanceRunner` (generic script/command executor replacing hardcoded Choco).
- [ ] Implement `ouwfctl` CLI with `clap` (status, enable, disable, thaw, commit, run-maintenance).
- [ ] Implement `openuwf-ui` prototype using `winsafe` (native Win32 dialog, dashboard, hotkey).

---

## Milestone 2: `openuwf.sys` RAM-Only Proof-of-Concept Driver
- [ ] Initialize `openuwf-driver` crate using `cargo-wdk` and `windows-drivers-rs`.
- [ ] Implement Volume Upper Filter driver entry and device attachment logic above `partmgr.sys`.
- [ ] Create non-paged pool lookaside RAM cache (Tier 1).
- [ ] Implement Radix tree LBA translation table.
- [ ] Verify non-destructive volume redirection on test partition (`D:`) via Hyper-V/KDNET.

---

## Milestone 3: Hybrid Overlay & Boot Immuntability
- [ ] Pre-allocated swap file (`C:\openuwf_swap.bin`) creation and extent query (`FSCTL_GET_RETRIEVAL_POINTERS`).
- [ ] Driver Tier 2 disk spillover logic using direct IRPs (`SL_OVERRIDE_VERIFY_VOLUME`).
- [ ] `SERVICE_BOOT_START` attachment for system partition (`C:`).
- [ ] Fast Startup / Hibernation suppression (`HiberbootEnabled = 0`, power IRP interception).
- [ ] Thaw-for-N-Reboots state machine in service & driver.

---

## Milestone 4: WMI Provider & Exam Lockdown
- [ ] Implement pure Rust Decoupled WMI Provider via `IWbemDecoupledRegistrar` (`root\uwfopen`).
- [ ] Classroom Exam Mode:
  - WFP Layer 3/4 network filtering (whitelist LMS URL, DNS, NTP).
  - PnP notification interceptor blocking USB Mass Storage (`USBSTOR`).
  - Process execution monitor terminating unauthorized executables.

---

## Milestone 5: Fleet Management & Packaging
- [ ] UDP telemetry broadcast client & Ed25519 authenticated remote control.
- [ ] GitHub Actions CI pipeline for reproducible builds.
- [ ] Driver signing pipeline (SignPath Foundation / Microsoft Hardware Dev Center).
- [ ] WiX MSI installer packaging.
