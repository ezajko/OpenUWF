<p align="center">
  <img src="assets/branding/logo.svg" alt="OpenUWF" width="420" />
</p>

# OpenUWF

Unified Write Filter and workstation lockdown suite for Windows 10 and Windows 11.

## Problem

Windows ships a built-in Unified Write Filter (`uwfflt.sys`), but restricts it to Enterprise, Education, and IoT LTSC editions. Workstations running Windows Home or Pro cannot use `uwfflt.sys` to discard disk writes on reboot, forcing labs, kiosks, and classrooms to use proprietary disk-protection software or manual re-imaging.

## Design Overview

OpenUWF separates disk write redirection, policy orchestration, Win32 FFI, and user interfaces into six crates:

- **Volume-level write redirection:** A kernel volume upper filter (`openuwf-driver`) intercepts `IRP_MJ_WRITE` above the partition manager and redirects writes to an in-memory Tier 1 cache with Tier 2 disk-swap spillover (`FSCTL_GET_RETRIEVAL_POINTERS`). The physical volume remains unmodified, so rebooting discards the overlay.
- **Boot-state persistence:** A 512-byte CRC32-verified superblock in the swap file tracks active vs. thawed-for-$N$-reboots state across power cycles and suppresses hibernation (`IRP_MN_SET_POWER` / `POWER_SYSTEM_HIBERNATE`) while frozen.
- **Service and WMI management:** A Session 0 service (`openuwf-service`) coordinates driver IOCTLs, Named Pipe IPC, overlay capacity watchdogs, `root\openuwf` WMI providers (`mof/openuwf.mof`), mTLS remote commands, UDP telemetry beacons, and a 7-subdomain lockdown coordinator.
- **FFI isolation:** User-mode Win32/COM/WFP/SetupAPI calls are isolated in `openuwf-win32`, keeping the protocol, service, CLI, and UI crates free of `unsafe` code (`#![forbid(unsafe_code)]`).
- **Typed configuration:** Timeouts, paths, thresholds, pipe names, and policy rules are stored in validated configuration structs with explicit `Default` values.

## Workspace Crates

| Crate | Artifact | `#![no_std]` | `unsafe` Policy | Role |
| :--- | :--- | :---: | :--- | :--- |
| [`openuwf-protocol`](crates/openuwf-protocol/README.md) | Library | Yes | `#![forbid(unsafe_code)]` | IOCTL codes, `#[repr(C)]` contracts, boot superblock, IPC framing, configuration & lockdown schemas |
| [`openuwf-driver`](crates/openuwf-driver/README.md) | `openuwf.sys` | Yes | Isolated FFI/WDM (`// SAFETY:`) | Volume upper filter, lock-free Adaptive Radix Tree LBA map, Tier 1/Tier 2 overlay, minifilter exclusion table |
| [`openuwf-win32`](crates/openuwf-win32/README.md) | Library | No | `#![deny(unsafe_code)]` | Audited Win32, COM, WFP, SetupAPI, and IOCTL FFI wrappers |
| [`openuwf-service`](crates/openuwf-service/README.md) | `openuwf-service.exe` | No | `#![forbid(unsafe_code)]` | Session 0 service, IPC dispatcher, WMI provider, watchdog, mTLS/UDP telemetry, 7-subdomain lockdown |
| [`openuwf-ctl`](crates/openuwf-ctl/README.md) | `ouwfctl.exe` | No | `#![forbid(unsafe_code)]` | Administrative CLI with text and `--json` output and documented exit codes |
| [`openuwf-ui`](crates/openuwf-ui/README.md) | `openuwf-ui.exe` | No | `#![forbid(unsafe_code)]` | Win32 tray daemon and administrative console (`winsafe`) |

## Documentation

| Audience | Document | Contents |
| :--- | :--- | :--- |
| **Operators** | [User Guide](docs/user-guide.md) | Tray states, Frozen vs. Thawed behavior, overlay warnings, break-glass unlock |
| **Administrators** | [Administrator Guide](docs/admin-guide.md) | `OpenUwfConfig`, `ouwfctl` reference, WMI (`root\openuwf`), `LockdownProfile` TOML |
| **Developers** | [Developer Guide](docs/developer-guide.md) | Toolchains, safety boundaries, spec-first workflow, verification commands |
| **Testing** | [Testing Guide](docs/testing-guide.md) | Offline host tests, Windows cross-build, QEMU/KVM Windows 11 + `Driver Verifier` lab |
| **Risk & Coverage** | [Risk Register](docs/risk-register.md) | Automated test baseline, known gaps (`R-01`–`R-06`), and prioritized mitigations |
| **Branding** | [Branding Specification](docs/branding.md) | SVG assets, tray icon states, CLI banner |
| **Specifications** | [Specification Index](docs/specs/) | Subsystem specs `01`–`09`, [MOF Schema](mof/openuwf.mof), [ADRs](.agents/overview.md), [Roadmap](.agents/roadmap.md) |

## Build and Test

Prerequisites:
- **User-mode crates:** Rust `stable` (`x86_64-pc-windows-msvc` for Windows, or `x86_64-unknown-linux-gnu` for offline host testing).
- **Kernel driver (`openuwf-driver`):** Rust `nightly-x86_64-pc-windows-msvc`, `cargo-wdk`, and WDK 10/11 for `.sys` builds; `cargo test -p openuwf-driver` runs the driver's simulation tests on Linux.

```bash
# Check no_std protocol compilation
cargo check --offline -p openuwf-protocol --no-default-features

# Run all user-mode unit and contract tests
RUSTFLAGS="-D warnings" cargo test --offline --workspace --exclude openuwf-driver

# Run driver simulation tests
cargo test --offline -p openuwf-driver

# Check formatting
cargo fmt --check
```

## Example CLI Usage (`ouwfctl`)

```powershell
ouwfctl status --verbose
ouwfctl volume protect C
ouwfctl enable
ouwfctl thaw --reboots 2
ouwfctl exclude add "%ProgramData%\AppData\License"
ouwfctl lock check --profile academic-exam
ouwfctl lock apply --profile academic-exam --duration-minutes 90
ouwfctl lock status
```

## References

- Microsoft WDK: [Unified Write Filter (UWF) overview](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/)
- Microsoft WDK: [Writing a Storage Filter Driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-filter-drivers)
- Microsoft WDK: [`FSCTL_GET_RETRIEVAL_POINTERS`](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_retrieval_pointers)
- Microsoft WDK: [Defining I/O Control Codes (`CTL_CODE`)](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes)

## Author & License

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**License:** [`GPL-3.0-or-later`](LICENSE) (GNU General Public License v3.0 or later).
