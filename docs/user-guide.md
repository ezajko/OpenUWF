<p align="center">
  <img src="../assets/branding/logo.svg" alt="OpenUWF" width="300" />
</p>

# OpenUWF — User & Operator Guide

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Target Audience:** Workstation operators, laboratory instructors, proctors, and end-users.

---

## 1. Overview

OpenUWF protects Windows 10 and Windows 11 workstations by intercepting disk writes before they reach physical storage. When protection is active (**Frozen**), any files created, modified, or deleted during a session exist only in a temporary overlay (RAM and/or swap file) and are discarded automatically when the machine restarts.

When a **Workstation Lockdown** profile is active, OpenUWF additionally enforces network, USB peripheral, application, desktop, audio/power, workspace, and Windows Update restrictions for the duration of the session.

---

## 2. System Tray Indicators (`openuwf-ui`)

The OpenUWF notification area icon (`openuwf-ui.exe`) displays the live operational state of the workstation. Each state uses a distinct icon shape and color token defined in the [Branding Specification](branding.md):

| Tray Icon | State | Color | Meaning | User Impact |
| :---: | :--- | :--- | :--- | :--- |
| <img src="../assets/branding/tray/tray-frozen.svg" width="24" /> | **Frozen** | Cobalt (`#0284C7`) | Write filter active | All changes to protected drives are temporary and reset on reboot. |
| <img src="../assets/branding/tray/tray-thawed.svg" width="24" /> | **Thawed** | Amber (`#D97706`) | Maintenance mode | Changes are written directly to disk and persist after reboot. |
| <img src="../assets/branding/tray/tray-warning.svg" width="24" /> | **Warning** | Ochre (`#EAB308`) | Overlay > 80% full | Temporary storage is filling up. Save external work and plan a reboot. |
| <img src="../assets/branding/tray/tray-critical.svg" width="24" /> | **Critical** | Crimson (`#DC2626`) | Overlay exhausted | Overlay capacity reached critical threshold; writes may fail or trigger reboot. |
| <img src="../assets/branding/tray/tray-exam.svg" width="24" /> | **Lockdown** | Violet (`#7C3AED`) | Lockdown profile active | Network, USB, hotkey, or application containment policies are enforced. |

---

## 3. Working on a Frozen Workstation

### What Happens to Your Files
- **Protected Volumes (typically `C:`):** Documents saved to Desktop, Downloads, or Documents on a protected drive will disappear after a restart.
- **Persistent Exclusions:** Administrators can exclude specific folders (for example, an antivirus definition directory or a dedicated data partition `D:`). Files stored inside excluded paths or unprotected drives are retained across reboots.
- **Fast Startup & Hibernation:** OpenUWF disables Windows Fast Startup (`HiberbootEnabled = 0`) and blocks hibernation while protection is active so every reboot guarantees a clean disk state.

### Overlay Capacity Warnings
Every write to a protected volume consumes space in the overlay:
1. **Tier 1 (RAM):** Absorbs initial writes in non-paged kernel memory (default limit: 1 GB).
2. **Tier 2 (Disk Spillover):** Automatically receives overflow blocks when Tier 1 approaches capacity (default limit: 20 GB).

When total overlay consumption crosses the **Warning Threshold** (default `80%`), a Windows notification alerts the user. If consumption reaches the **Critical Threshold** (default `92%`), the system initiates an automated reboot or throttles writes to prevent data corruption. Large downloads, ISO extractions, or Windows Updates should not be run while Frozen.

---

## 4. Operating During a Workstation Lockdown Session

When an instructor or administrator applies a **Lockdown Profile** (such as `academic-exam` or a kiosk profile), the tray icon switches to **Violet** (`tray-exam.ico`) and the following safeguards may be active depending on the profile:

- **Network Containment:** Internet access is restricted to whitelisted hosts, subnets, and ports (such as an institutional LMS). DNS-over-HTTPS/TLS bypasses, VPN ports, and peer-to-peer LAN discovery are blocked.
- **USB & Display Policy:** USB Mass Storage (`USBSTOR`) and unauthorized device IDs are blocked while keyboards/mice (HID) remain functional. Multi-monitor setups may be restricted to a single display.
- **Application & Shell Guard:** Only permitted applications can run. Virtualization tools (`wsl.exe`, `vmwp.exe`, `VirtualBoxVM.exe`) and system hotkeys (`Win`, `Alt+Tab`, `Alt+F4`, `PrintScreen`, Task Manager) may be suppressed. A semi-transparent watermark (`{HOSTNAME} | {USERNAME} | {TIMESTAMP}`) may appear on screen.
- **Audio & Power:** Microphones may be muted and locked; system sleep and screen turn-off are suppressed during timed sessions.
- **System Updates:** Windows Update (`wuauserv`, `UsoSvc`), `BITS`, and Delivery Optimization (`DoSvc`) are paused so background downloads do not exhaust the overlay or force a mid-session reboot.

### Ephemeral Scratchpad Workspace
If the active profile enables an ephemeral workspace (default template: `%SystemDrive%\LockdownWorkspace`):
1. Starter files or instructions are seeded automatically into the workspace folder at session start.
2. Save your deliverables inside this designated workspace directory (respecting the configured size quota).
3. Upon normal session release, the workspace manager computes a SHA-256 package hash for submission and purges the temporary directory if `purge_on_exit` is enabled.

### Session Timers & Emergency Break-Glass
- Timed profiles display warning notifications at configured milestones (for example, 15, 5, and 1 minute remaining).
- If an administrator or proctor must unlock a workstation offline due to an emergency, the **Break-Glass** PIN/secret unlocks the containment layers immediately via `ouwfctl lock break-glass --secret <PIN>` or WMI, and records an audit entry.

---

## 5. Administrative Console (`openuwf-ui`)

Launching `openuwf-ui.exe --show` opens the native Win32 administrative window:
- **Telemetry View:** Displays current/next-boot filter state, active volume protection, and live Tier 1 RAM / Tier 2 Disk overlay usage bars.
- **Authenticated Actions:** Enabling, disabling, thawing, or committing files requires authenticating with the configured administrative passphrase.

---

## 6. Troubleshooting & FAQ

- **Changes disappeared after reboot:** The workstation was **Frozen**. Save persistent files on an unprotected volume (such as `D:`) or inside an administrator-configured exclusion path, or ask an administrator to run `ouwfctl commit` / `ouwfctl thaw`.
- **Overlay reached 80% (Warning) or 92% (Critical):** Stop large downloads or installers, save external work, and reboot the machine to clear the temporary overlay.
- **USB drive or second monitor blocked:** An active **Workstation Lockdown** profile restricts removable storage or secondary displays. Contact the lab administrator or proctor if an authorized exception or break-glass unlock is required.

For configuration, CLI commands, and WMI automation, see the [Administrator Guide](admin-guide.md).
