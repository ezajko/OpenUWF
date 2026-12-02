<p align="center">
  <img src="../assets/branding/logo.svg" alt="OpenUWF" width="300" />
</p>

# OpenUWF — Local Testing & Verification Guide

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Target Audience:** Developers, kernel contributors, and QA engineers running local verification on Linux or Windows.

---

## 1. Three-Tier Testing Strategy

Because OpenUWF spans `#![no_std]` Ring 0 kernel logic, Session 0 Windows services, and Session 1 Win32 UI components, local verification is organized into three tiers:

| Tier | Environment | Execution Time | Scope |
| :--- | :--- | :--- | :--- |
| **Tier 1: Host Logic & Contract Tests** | Linux or Windows (`stable`) | < 5 seconds | Protocol ABI, `#[no_std]` checks, `ConfigStore`, IPC framing, `LockdownCoordinator`, WFP/PnP/Process/Update/Workspace engines, `ShardedOverlayMap`, `MinifilterExclusionTable`, UDP/mTLS anti-replay |
| **Tier 2: Windows Binary & WDK Build** | Windows VM / `cargo-xwin` | 1–2 minutes | `x86_64-pc-windows-msvc` user-mode binaries + `nightly` `cargo-wdk` build of `openuwf.sys` |
| **Tier 3: QEMU/KVM Windows 11 Lab** | `/dev/kvm` + QCOW2 Snapshots | Interactive / E2E | Live `D:` / `C:` write filtering, Tier 2 disk spillover, `FltMgr` exclusions, `Driver Verifier`, KDNET WinDbg, WMI `root\openuwf`, and Session 0/1 Lockdown |

---

## 2. Tier 1: Host-Side Verification Commands

Run these commands after every code change:

```bash
# 1. Verify #[no_std] compilation of the shared protocol crate
cargo check --offline -p openuwf-protocol --no-default-features

# 2. Run all user-mode unit, contract, and edge-case tests with warnings as errors
RUSTFLAGS="-D warnings" cargo test --offline --workspace --exclude openuwf-driver

# 3. Run all Ring 0 driver logic, concurrency, and minifilter tests
cargo test --offline -p openuwf-driver

# 4. Enforce formatting
cargo fmt --check
```

### 2.1 Normalized Integration Test Layout by Domain

Integration tests under `crates/*/tests/` are organized into crate-local `common/mod.rs` fixtures and domain-scoped entry binaries (with topic submodules where appropriate) so individual subsystems can be run quickly via `--test <domain>`:

| Crate | Domain Test Binaries (`tests/<domain>.rs`) |
| :--- | :--- |
| `openuwf-protocol` | `config`, `ioctl`, `ipc`, `lockdown` |
| `openuwf-driver` | `data_structures`, `overlay`, `dispatch`, `boot_and_filter` |
| `openuwf-service` | `backend`, `ipc`, `wmi`, `lockdown`, `fleet`, `service_and_e2e` |
| `openuwf-ctl` | `cli`, `fleet` |
| `openuwf-ui` | `config`, `state` |

---

## 3. Tier 2: Windows & WDK Build Setup

- **User-mode crates (`ouwfctl.exe`, `openuwf-service.exe`, `openuwf-ui.exe`):** Can be cross-compiled from Linux using `cargo-xwin` targeting `x86_64-pc-windows-msvc` or built natively inside the Windows test VM.
- **Kernel driver (`openuwf.sys`):** Requires `nightly-x86_64-pc-windows-msvc`, `cargo-wdk`, and Windows Driver Kit (WDK) 10/11 inside a Windows environment.

---

## 4. Tier 3: Local QEMU/KVM Windows 11 Test Lab

When running on a Linux host with `/dev/kvm`, `qemu-system-x86_64`, and `virsh` (libvirt):

### 4.1 VM Storage & Snapshot Topology
1. **OS Volume (`win11-os.qcow2`):** Windows 11 Pro or Home (validates edition-gate bypass).
2. **Isolated Test Volume (`test-d.qcow2`, 4 GB NTFS as `D:`):** Always attach and validate `openuwf.sys` on `D:` first before attaching `UpperFilters` to `C:`.
3. **Instant Snapshot Rollback:** Always capture a clean QCOW2 snapshot before loading or updating `openuwf.sys`:
   ```bash
   virsh snapshot-create-as openuwf-win11 pre-driver-test
   # Revert immediately if a BSOD or boot loop occurs:
   virsh snapshot-revert openuwf-win11 pre-driver-test
   ```
4. **Workspace Sharing:** Expose the host repository via QEMU SMB (`-nic user,smb=/path/to/OpenUWF`) or `virtiofs` so newly built artifacts are immediately available inside the VM.

### 4.2 Test-Signing, KDNET & Driver Verifier
Inside an elevated prompt in the Windows VM:

```cmd
bcdedit /set testsigning on
bcdedit /debug on
bcdedit /dbgsettings net hostip:<HOST_IP> port:50000 key:1.2.3.4
verifier /standard /driver openuwf.sys
```

Sign `openuwf.sys` with a local self-signed certificate (`New-SelfSignedCertificate` + `signtool`) installed into `LocalMachine\Root` and `LocalMachine\TrustedPublisher`.

### 4.3 End-to-End VM Acceptance Checklist
1. **Service & CLI Smoke Test (`--mock`):**
   - `openuwf-service.exe --console --mock --config C:\OpenUWF\config.toml`
   - Verify `ouwfctl status --json`, `ouwfctl lock check/status`, `ouwfctl fleet status` (and authenticated `ouwfctl --password-stdin lock apply --profile ...` / `lock release` with a configured `[auth].passphrase_hash` or `allow_elevated_admin_bypass = true`).
2. **WMI Registration & CIM Queries:**
   - `mofcomp mof\openuwf.mof`
   - `Get-CimInstance -Namespace root\openuwf -ClassName UWF_Filter`
   - `Get-CimInstance -Namespace root\openuwf -ClassName OpenUWF_Lockdown`
3. **Kernel Write Filter on `D:`:**
   - Write test files to `D:`, verify Tier 1 RAM and Tier 2 `D:\openuwf_swap.bin` spillover, reboot, and confirm `D:` reverts byte-for-byte.
   - Verify `ouwfctl --password-stdin thaw --reboots 2`, `ouwfctl --password-stdin exclude add "D:\Persist"`, and `ouwfctl --password-stdin commit "D:\Persist\file.txt"`.
4. **Workstation Lockdown (Standard User Session):**
   - Log into a non-admin account in Session 1 while `openuwf-service` runs in Session 0 (`SYSTEM`).
   - Verify WFP network isolation, `USBSTOR` / hardware ID blocking, `WaaSMedicSvc` containment, `WH_KEYBOARD_LL` hotkey suppression, and `break-glass` recovery.

### 4.4 Automated Pester Acceptance Runner
Steps §4.3.1–§4.3.4 are codified in [OpenUWF.Acceptance.Tests.ps1](../scripts/powershell/Tests/OpenUWF.Acceptance.Tests.ps1) (`Pester` 5 tags: `ServiceSmoke`, `WmiContract`, `DriverPreReboot`, `DriverPostReboot`, `Lockdown`):

```powershell
# Pre-reboot smoke, WMI, and D: sentinel/commit setup
Invoke-Pester -Path .\scripts\powershell\Tests\OpenUWF.Acceptance.Tests.ps1 -Tag ServiceSmoke,WmiContract,DriverPreReboot

# After VM reboot: verify D: overlay reversion + lockdown lifecycle
Invoke-Pester -Path .\scripts\powershell\Tests\OpenUWF.Acceptance.Tests.ps1 -Tag DriverPostReboot,Lockdown
```

---

## 5. References

- [Microsoft WDK: Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier)
- [Microsoft WDK: Setting Up KDNET Network Kernel Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection)
- [OpenUWF Test Baseline & Risk Register](risk-register.md)
- [OpenUWF Test Suite Refactoring & Expansion Plan](test-refactoring-plan.md)
