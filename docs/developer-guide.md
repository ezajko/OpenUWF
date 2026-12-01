<p align="center">
  <img src="../assets/branding/logo.svg" alt="OpenUWF" width="300" />
</p>

# OpenUWF — Developer & Architecture Guide

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Target Audience:** Rust systems engineers, Windows kernel contributors, and maintainers.

---

## 1. Repository & Workspace Structure

```text
OpenUWF/
├── AGENTS.md                  # Engineering invariants & agent workflow
├── Cargo.toml                 # Workspace definition & shared dependencies
├── LICENSE                    # GNU GPL v3.0 (GPL-3.0-or-later)
├── README.md                  # Project entry point
├── .agents/
│   ├── coding_standards.md    # Memory safety, IRQL, and safety conventions
│   ├── overview.md            # Architectural Decision Records (ADR-001 .. ADR-020)
│   └── roadmap.md             # Milestone checklist
├── assets/branding/           # Master SVGs, PNGs, Windows .ico suite, ASCII banner
├── docs/
│   ├── audit-remediation.md   # Active remediation tracker (A-01 .. A-17)
│   ├── branding.md            # Visual identity & shell resource specification
│   ├── user-guide.md          # Operator documentation
│   ├── admin-guide.md         # Deployment, CLI, WMI, and profile documentation
│   ├── developer-guide.md     # This document
│   ├── risk-register.md       # Automated test baseline & prioritized risk register
│   ├── testing-guide.md       # Three-tier testing & QEMU/KVM lab guide
│   └── specs/                 # Formal subsystem specifications (01 .. 11)
├── mof/
│   └── openuwf.mof            # WMI schema for root\openuwf
└── crates/
    ├── openuwf-protocol/      # #[no_std] ABI, IOCTL codes, IPC framing, typed config
    ├── openuwf-driver/        # #[no_std] Ring 0 volume upper filter + minifilter
    ├── openuwf-win32/         # Audited Win32/COM/WFP/SetupAPI/IOCTL FFI isolation shim
    ├── openuwf-service/       # Session 0 service, IPC server, WMI, lockdown engines
    ├── openuwf-ctl/           # Administrative CLI (ouwfctl)
    └── openuwf-ui/            # Native Win32 GUI & tray daemon (winsafe)
```

---

## 2. Toolchain Requirements

### User-Mode Crates (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, `openuwf-ui`)
- **Toolchain:** Rust `stable` (`x86_64-pc-windows-msvc` for Windows binaries; `x86_64-unknown-linux-gnu` is supported for cross-platform protocol, coordinator, WMI dispatcher, and CLI logic tests).

### Kernel Driver (`openuwf-driver`)
- **Toolchain:** `nightly-x86_64-pc-windows-msvc`
- **Build Tooling:** `cargo-wdk` + Windows Driver Kit (WDK) 10/11 + `windows-drivers-rs`
- **Allocator:** Kernel non-paged pool (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`)

---

## 3. Non-Negotiable Engineering Invariants

All contributions must satisfy the rules defined in [`AGENTS.md`](../AGENTS.md) and [`.agents/coding_standards.md`](../.agents/coding_standards.md):

1. **User-Mode Memory Safety:** `#![forbid(unsafe_code)]` is enforced across `openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, and `openuwf-ui`. All user-mode Win32/COM/WFP/SetupAPI FFI is isolated in `openuwf-win32` (`#![deny(unsafe_code)]` with 4-point `// SAFETY:` comments).
2. **Kernel `unsafe` Isolation:** In `openuwf-driver`, `unsafe` is permitted only at WDM/FFI boundaries. Every `unsafe` block must include a `// SAFETY:` comment specifying pointer validity, alignment, ownership, and IRQL constraints (`PASSIVE_LEVEL` vs. `DISPATCH_LEVEL`).
3. **Zero Hardcoding Mandate:** Never hardcode paths, timeouts, buffer sizes, ports, thresholds, or magic numbers. Declare them in typed configuration structs with `Default` and `validate()`.
4. **Specification-First Development:** Author or amend the formal specification in `docs/specs/` before writing production code. Implementation ambiguities are treated as specification bugs.
5. **Strict TDD:** Every subsystem requires unit and contract tests covering nominal behavior, boundary conditions, and malformed/hostile inputs.
6. **Zero Warnings & Atomic Commits:** All targets must compile cleanly with `-D warnings` and follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).

---

## 4. Subsystem Architecture Notes

### Kernel Overlay (`openuwf-driver`)
- **Two-Tier Hybrid Redirect:** Tier 1 RAM lookaside backed by Tier 2 NTFS cluster-mapped swap (`FSCTL_GET_RETRIEVAL_POINTERS` + `SL_OVERRIDE_VERIFY_VOLUME` in Batch 5 WDK target).
- **Sharded Overlay Index (`sharded_map.rs` & `cache.rs`):** Concurrent sharded LBA translation (`KernelExSpinLock` + per-slot generation CAS to keep I/O outside spinlocks), superseding legacy `RadixTree` ART (`radix.rs`).
- **Boot Immutability:** `SERVICE_BOOT_START` attachment, boot superblock persistence (`0x4F555746_53544154`) for `thaw` countdowns, and `HiberbootEnabled = 0` / hibernation IRP interception.

### Session 0 Service (`openuwf-service`)
- **IPC Dispatcher (`dispatcher.rs`):** Decodes `IpcRequest` frames (`OUWF` magic, 16-byte fixed header, `postcard` payload) and routes to `WriteFilterBackend` or `LockdownCoordinator`.
- **Decoupled WMI Provider (`wmi/mod.rs`):** Implements `root\openuwf` class enumeration, instance lookup, and method execution for `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, and `OpenUWF_Lockdown`.
- **Lockdown Coordinator (`lockdown/coordinator.rs`):** Orchestrates pre-flight checks, sequential enforcement across 7 subdomain traits (`lockdown/traits.rs`), automatic rollback on partial enforcement failure, session timer ticks, and break-glass recovery.

### Protocol Crate (`openuwf-protocol`)
- Compiles in `#![no_std]` mode (`default-features = false`) for inclusion in `openuwf-driver`, and with `std` for user-mode crates. Always gate `alloc` vs. `std` imports appropriately when modifying `openuwf-protocol`.

---

## 5. Build, Test, and Verification

Run these commands after any change:

```bash
# 1. Build all user-mode crates
cargo build --workspace --exclude openuwf-driver

# 2. Verify zero compiler warnings across all libs, binaries, and tests
RUSTFLAGS="-D warnings" cargo check --workspace --exclude openuwf-driver --all-targets

# 3. Execute all user-mode unit and contract tests (with warnings as errors)
RUSTFLAGS="-D warnings" cargo test --offline --workspace --exclude openuwf-driver

# 4. Execute driver simulation and concurrency tests
cargo test --offline -p openuwf-driver

# 5. Verify #[no_std] compilation of the protocol crate
cargo check --offline -p openuwf-protocol --no-default-features

# 6. Check formatting
cargo fmt --check
```

For full QEMU/KVM Windows 11 VM setup, `Driver Verifier`, KDNET debugging, and end-to-end acceptance testing, see [Testing Guide](testing-guide.md).

---

## 6. Branding & Windows Shell Resource Integration

Visual assets and shell icons live in `assets/branding/` and are governed by [`docs/branding.md`](branding.md):
- **CLI Banner:** [`assets/branding/ascii-banner.txt`](../assets/branding/ascii-banner.txt)
- **Windows Icons:** Multi-resolution `.ico` files in `assets/branding/ico/` (`openuwf.ico` and `tray-*.ico`) prepared for future `winres` `build.rs` resource embedding on Windows targets.
- **Diagrams & Logos:** Pure SVG assets (`logo.svg`, `logo-mono-dark.svg`, `logo-mono-light.svg`, `schematic-write-filter.svg`).

---

## 7. References

- [Microsoft WDK: Storage Filter Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)
- [Microsoft WDK: File System Minifilter Drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/file-system-minifilter-drivers)
- [Microsoft WDK: `ExAllocatePool2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2)
- [`windows-drivers-rs`](https://github.com/microsoft/windows-drivers-rs)
