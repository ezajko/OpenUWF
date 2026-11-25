<p align="center">
  <img src="assets/branding/logo.svg" alt="OpenUWF — Unified Write Filter & Workstation Lifecycle Suite" width="420" />
</p>

<p align="center">
  <strong>Workstation State Immutability, Hybrid Write Filtering, and Profile-Driven Lockdown for Windows 10/11</strong>
</p>

---

OpenUWF is a pure Rust Unified Write Filter and workstation lifecycle management suite for Windows 10 and Windows 11. It provides sector-level reboot-to-restore disk protection across **Home, Pro, Enterprise, and Education** editions without Microsoft's edition lock on `uwfflt.sys`, while preserving `root\openuwf` WMI/CIM automation and adding a declarative, 7-subdomain Workstation Lockdown Framework.

## Problem & Scope

Windows includes the native Unified Write Filter (`uwfflt.sys`), but restricts it to Enterprise, Education, and IoT LTSC SKUs. Educational institutions, public kiosks, and SMB labs running Windows Pro or Home are forced to rely on proprietary third-party reboot-to-restore products or rebuild machines manually.

OpenUWF addresses this with a transparent, auditable stack:

- **Edition-Independent Disk Protection:** Volume upper filter driver (`openuwf-driver`) operating below the filesystem layer, redirecting sector writes to a two-tier RAM + Disk overlay so physical volumes remain unmodified across reboots.
- **Native WMI/CIM Compatibility:** Pure Rust decoupled WMI provider (`root\openuwf`) exposing `UWF_Filter`, `UWF_Volume`, `UWF_Overlay`, and `OpenUWF_Lockdown` classes via `mof/openuwf.mof`.
- **Two-Tier Hybrid Overlay & Lock-Free Indexing:** Tier 1 non-paged RAM pool backed by Tier 2 NTFS cluster-mapped spillover (`FSCTL_GET_RETRIEVAL_POINTERS`), indexed by a lock-free Adaptive Radix Tree (Arctic architecture) for 64-bit LBA translation.
- **Generalized Workstation Lockdown:** Profile-driven containment across 7 subdomains (WFP network filtering, PnP/Hardware ID black/whitelists, process sentinel, desktop shell & hotkey hooks, Core Audio/power guard, ephemeral workspace ingress/egress, and Windows Update containment).
- **Zero Hardcoding & Memory Safety:** All user-mode crates enforce `#![forbid(unsafe_code)]`. All operational paths, thresholds, ports, and limits are typed configuration fields with validated defaults.

---

## Architecture

<p align="center">
  <img src="assets/branding/schematic-write-filter.svg" alt="OpenUWF Two-Tier Hybrid Write Filter Architecture" width="760" />
</p>

### Workspace Crates

| Crate | Binary / Artifact | `#![no_std]` | `unsafe` Policy | Responsibility |
| :--- | :--- | :---: | :--- | :--- |
| [`openuwf-protocol`](crates/openuwf-protocol) | Library | Yes | `#![forbid(unsafe_code)]` | IOCTL codes, `#[repr(C)]` boot superblock, Named Pipe IPC framing, `OpenUwfConfig`, `LockdownProfile` contracts |
| [`openuwf-driver`](crates/openuwf-driver) | `openuwf.sys` | Yes | Isolated FFI/WDM only (`// SAFETY:`) | Ring 0 volume upper filter, Arctic lock-free ART LBA map, Tier 1 RAM / Tier 2 disk spillover, hibernation suppression |
| [`openuwf-service`](crates/openuwf-service) | `openuwf-service.exe` | No | `#![forbid(unsafe_code)]` | Session 0 service, Named Pipe IPC dispatcher, decoupled WMI provider, overlay watchdog, 7-subdomain lockdown coordinator |
| [`openuwf-ctl`](crates/openuwf-ctl) | `ouwfctl.exe` | No | `#![forbid(unsafe_code)]` | Administrative CLI with human-readable tables, `--json` output, and deterministic exit codes |
| [`openuwf-ui`](crates/openuwf-ui) | `openuwf-ui.exe` | No | `#![forbid(unsafe_code)]` | Native Win32 administrative console and notification area tray daemon (`winsafe`) |

---

## Documentation

Documentation is organized by audience:

| Audience | Document | Contents |
| :--- | :--- | :--- |
| **End-Users & Operators** | [User Guide](docs/user-guide.md) | System tray state indicators, Frozen vs. Thawed behavior, overlay capacity warnings, active lockdown sessions, break-glass unlock |
| **System Administrators** | [Administrator Guide](docs/admin-guide.md) | Configuration (`OpenUwfConfig`), full `ouwfctl` CLI reference, PowerShell/WMI (`root\openuwf`), declarative `LockdownProfile` TOML authoring |
| **Developers & Contributors** | [Developer Guide](docs/developer-guide.md) | Toolchain setup, Ring 0 vs. user-mode safety rules, specification-first workflow, TDD & verification commands, asset integration |
| **Testing & QA Lab** | [Testing Guide](docs/testing-guide.md) | Three-tier testing strategy, offline Rust checks, and QEMU/KVM Windows 11 snapshot + `Driver Verifier` lab setup |
| **Visual Identity** | [Branding Specification](docs/branding.md) | Logomark geometry, color tokens, 5-state tray icon matrix, Windows `.rc` / `.ico` integration, CLI ASCII banner |
| **Architecture & Specs** | [Specification Index](docs/specs/) | Formal subsystem specifications (`01` through `09`), [MOF Schema](mof/openuwf.mof), [ADRs](.agents/overview.md), [Roadmap](.agents/roadmap.md) |

---

## Quick Start (Build & Verification)

### Prerequisites

- **User-mode crates (`protocol`, `service`, `ctl`, `ui`):** Rust `stable` toolchain (`x86_64-pc-windows-msvc` for Windows deployment, or `x86_64-unknown-linux-gnu` for cross-platform protocol/service/CLI testing).
- **Kernel driver (`openuwf-driver`):** Rust `nightly-x86_64-pc-windows-msvc`, `cargo-wdk`, and Windows Driver Kit (WDK) 10/11.

### Build & Test Commands

```bash
# Build all user-mode crates
cargo build --workspace --exclude openuwf-driver

# Run all user-mode unit and contract test suites (101 tests)
cargo test --workspace --exclude openuwf-driver

# Enforce zero-warning compilation across all targets
RUSTFLAGS="-D warnings" cargo check --workspace --exclude openuwf-driver --all-targets
```

### Example CLI Operations (`ouwfctl`)

```powershell
# Query write filter and volume protection status
ouwfctl status --verbose

# Protect volume C: and enable write filter on next boot
ouwfctl volume protect C
ouwfctl enable

# Thaw workstation for 2 consecutive reboots (maintenance window)
ouwfctl thaw --reboots 2

# Add a persistent path exclusion (survives Frozen reboots)
ouwfctl exclude add "%ProgramData%\AppData\License"

# Verify readiness and apply a Workstation Lockdown profile
ouwfctl lock check --profile academic-exam
ouwfctl lock apply --profile academic-exam --duration-minutes 90
ouwfctl lock status
```

---

## Project Status

- **Milestones 1–5:** Complete (`openuwf-protocol`, `openuwf-ctl`, `openuwf-service`, `openuwf-ui`, `openuwf-driver` hybrid overlay + Arctic ART, `root\openuwf` WMI provider, and 7-subdomain Workstation Lockdown Framework).
- **Milestone 6 (Next):** mTLS 1.3 fleet telemetry & UDP discovery beacon, GitHub Actions CI, SignPath WHQL attestation signing, and WiX MSI packaging. See [`.agents/roadmap.md`](.agents/roadmap.md).

---

## Author & License

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**License:** Dual-licensed under `MIT OR Apache-2.0` (see [`Cargo.toml`](Cargo.toml)).
