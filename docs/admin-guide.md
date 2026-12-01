<p align="center">
  <img src="../assets/branding/logo.svg" alt="OpenUWF" width="300" />
</p>

# OpenUWF — System Administrator & Deployment Guide

**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Target Audience:** Windows system administrators, lab infrastructure engineers, and DevOps/MDM teams.

---

## 1. System Components

An OpenUWF deployment consists of four runtime components:

| Component | Binary | Context | Role |
| :--- | :--- | :--- | :--- |
| Kernel Filter Driver | `openuwf.sys` | Ring 0 (`SERVICE_BOOT_START`) | Sector-level volume upper filter, Tier 1 RAM / Tier 2 disk overlay, Arctic ART LBA index |
| Session 0 Service | `openuwf-service.exe` | LocalSystem Service | Named Pipe IPC server, WMI decoupled provider, overlay watchdog, lockdown coordinator |
| Administrative CLI | `ouwfctl.exe` | Elevated User / Scripts | Interactive and JSON-scriptable command-line management |
| Tray & Console UI | `openuwf-ui.exe` | Interactive Desktop | System tray state indicator and Win32 administrative console |

### WMI Repository Registration

Before querying `root\openuwf` via PowerShell or WMI, compile the schema into the Windows WMI repository from an elevated prompt:

```powershell
mofcomp mof\openuwf.mof
```

---

## 2. Runtime Configuration (`OpenUwfConfig`)

OpenUWF avoids hardcoded operational paths and thresholds. All parameters are modeled in `OpenUwfConfig` (`crates/openuwf-protocol/src/config.rs`) and support Windows environment variable expansion (such as `%SystemDrive%`, `%ProgramData%`, `%SystemRoot%`).

### Key Configuration Sections & Defaults

```toml
[service]
pipe_name = '\\\\.\pipe\OpenUWF_IPC'
driver_device_name = '\\\\.\OpenUWFControl'
wmi_namespace = 'root\openuwf'
log_level = "info"
max_concurrent_ipc_clients = 16

[overlay]
overlay_type = 2                        # 0 = RAM, 1 = Disk, 2 = Hybrid (Tier 1 + Tier 2)
tier1_ram_cache_bytes = 1073741824      # 1 GB non-paged RAM pool
tier2_swap_file_bytes = 21474836480     # 20 GB NTFS cluster-mapped swap
swap_file_path = '%SystemDrive%\openuwf_swap.bin'
warning_threshold_percent = 80
critical_reboot_threshold_percent = 92

[watchdog]
poll_interval_ms = 2000
critical_reboot_delay_seconds = 60
enable_toast_notifications = true

[auth]
session_ttl_seconds = 900
max_failed_attempts = 5
lockout_duration_seconds = 300

[mtls]
enabled = false
transport_mode = "Disabled"             # Disabled | PskAead | Mtls
listen_address = "0.0.0.0"
listen_port = 8443
psk_key_path = '%ProgramData%\OpenUWF\fleet.key'
ca_certificate_path = '%ProgramData%\OpenUWF\certs\ca.crt'
server_certificate_path = '%ProgramData%\OpenUWF\certs\server.crt'
server_private_key_path = '%ProgramData%\OpenUWF\certs\server.key'
require_client_cert = true
allowed_client_common_names = []

[telemetry]
beacon_enabled = false
beacon_port = 9876
multicast_group = "239.255.79.85"
unicast_targets = []
heartbeat_interval_seconds = 30
max_replay_skew_seconds = 60
```

---

## 3. `ouwfctl` CLI Reference

### Global Flags & Environment Variables

| Flag | Short | Environment Variable | Default | Description |
| :--- | :---: | :--- | :--- | :--- |
| `--json` | `-j` | `OUWF_JSON` | `false` | Emit machine-readable JSON (`CliOutput<T>`) |
| `--quiet` | `-q` | `OUWF_QUIET` | `false` | Suppress headers and informational banners |
| `--pipe <PATH>` | `-p` | `OUWF_PIPE_NAME` | `\\.\pipe\OpenUWF_IPC` | Target Named Pipe path |
| `--timeout <SECS>` | `-t` | `OUWF_TIMEOUT_SECS` | `15` | IPC transaction timeout in seconds |
| `--password <PASS>` | — | `OUWF_PASSWORD` | — | Administrative passphrase |
| `--password-stdin` | — | — | `false` | Read administrative passphrase from `stdin` |

### Deterministic Exit Codes

| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| `0` | `EXIT_SUCCESS` | Operation completed cleanly |
| `1` | `EXIT_GENERAL_ERROR` | General execution or pre-flight failure |
| `2` | `EXIT_AUTH_FAILED` | Invalid passphrase or unauthorized request |
| `3` | `EXIT_IPC_UNAVAILABLE` | Unable to connect to Session 0 Named Pipe |
| `4` | `EXIT_INVALID_ARGUMENT` | Invalid CLI argument, drive letter, or profile path |
| `5` | `EXIT_OVERLAY_FULL` | Overlay storage capacity exhausted (`0x80070070`) |

### Write Filter Commands

```powershell
# Filter status & overlay telemetry
ouwfctl status [--verbose] [--json]

# Enable / disable protection (next boot by default, or --now)
ouwfctl enable [--now]
ouwfctl disable [--now]

# Remain unprotected for N consecutive reboots for patching/maintenance
ouwfctl thaw --reboots 2

# Volume protection management
ouwfctl volume protect C
ouwfctl volume unprotect D

# Synchronous file commit from overlay to physical disk
ouwfctl commit "C:\ProgramData\App\license.dat"

# Persistent path exclusions
ouwfctl exclude add "C:\ProgramData\Microsoft\WlanSvc\Profiles"
ouwfctl exclude remove "C:\Temp\Scratch"

# Trigger automated maintenance profile
ouwfctl maintenance run --profile lab-base-dev

# Query fleet telemetry & mTLS beacon summary
ouwfctl fleet status [--json]

# Discover workstations emitting UDP telemetry beacons on the LAN
ouwfctl fleet discover [--bind 0.0.0.0:9876] [--multicast 239.255.79.85] [--listen-ms 2000]

# Sign and send a remote fleet command (or --dry-run to print the signed envelope)
ouwfctl fleet send --target 10.10.20.15:8443 --secret "<FLEET_KEY>" --action query [--json]
```

### Workstation Lockdown Commands (`ouwfctl lock`)

```powershell
# List built-in profile templates
ouwfctl lock list

# Run non-destructive pre-flight readiness verification
ouwfctl lock check --profile academic-exam
ouwfctl lock check --profile C:\Configs\profiles\chemistry-lab.toml

# Apply a profile (with optional duration override in minutes)
ouwfctl lock apply --profile C:\Configs\profiles\chemistry-lab.toml --duration-minutes 90

# Query live lockdown state, remaining timer, and 7-subdomain summary
ouwfctl lock status [--json]

# Release active lockdown session
ouwfctl lock release [--token <ADMIN_TOKEN>]

# Emergency offline break-glass unlock
ouwfctl lock break-glass --secret <PROCTOR_SECRET>
```

---

## 4. PowerShell & WMI/CIM Automation (`root\openuwf`)

OpenUWF exposes four WMI classes under `root\openuwf` (defined in [`mof/openuwf.mof`](../mof/openuwf.mof)):

### Querying State

```powershell
# Query filter state and thaw countdown
Get-CimInstance -Namespace root\openuwf -ClassName UWF_Filter

# Query protected volumes
Get-CimInstance -Namespace root\openuwf -ClassName UWF_Volume

# Query Tier 1 / Tier 2 overlay usage
Get-CimInstance -Namespace root\openuwf -ClassName UWF_Overlay

# Query active lockdown session
Get-CimInstance -Namespace root\openuwf -ClassName OpenUWF_Lockdown
```

### Invoking Methods

```powershell
# Enable filter or configure thaw countdown
Invoke-CimMethod -Namespace root\openuwf -ClassName UWF_Filter -MethodName SetThawReboots -Arguments @{ RebootCount = 2 }

# Add persistent exclusion
Invoke-CimMethod -Namespace root\openuwf -ClassName UWF_Volume -MethodName AddExclusion -Arguments @{ DriveLetter = "C"; FileName = "\Data\Logs" }

# Pre-flight check & apply lockdown profile
$payload = Get-Content -Raw C:\Configs\profiles\exam.toml
Invoke-CimMethod -Namespace root\openuwf -ClassName OpenUWF_Lockdown -MethodName CheckReadiness -Arguments @{ ProfilePayload = $payload }
Invoke-CimMethod -Namespace root\openuwf -ClassName OpenUWF_Lockdown -MethodName ApplyProfile -Arguments @{ ProfilePayload = $payload }

# Release lockdown
Invoke-CimMethod -Namespace root\openuwf -ClassName OpenUWF_Lockdown -MethodName ReleaseLockdown -Arguments @{ AuthToken = "proctor-token" }
```

---

## 5. Authoring Declarative Lockdown Profiles (`LockdownProfile`)

Lockdown profiles are TOML documents validated against `LockdownProfile` (`crates/openuwf-protocol/src/lockdown/profile.rs`). Every subdomain is configured explicitly:

```toml
name = "academic-exam"
description = "Strict LMS Examination Lockdown"
version = "1.0.0"

[network]
mode = "BlockAllExceptWhitelist"       # AllowAll | BlockAllExceptWhitelist | BlockBlacklisted
allowed_hosts = ["lms.university.edu"]
allowed_subnets = ["10.10.20.0/24"]
block_doh_dot = true                   # Drops DoH/DoT resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9)
isolate_lan = true                     # Drops NetBIOS/mDNS/LLMNR lateral discovery
block_vpn = true                       # Drops WireGuard/OpenVPN/IPSec ports
internal_dns_servers = ["10.10.0.2"]
wfp_sublayer_weight = 65000

[[network.allowed_port_rules]]
protocol = "Tcp"
port = 443
description = "HTTPS LMS Traffic"

[peripherals]
block_usb_storage = true
allow_hid_devices = true
display_policy = "EnforceSingleDisplay" # AllowAny | EnforceSingleDisplay | EnforceMirrorOnly
block_bluetooth_transfer = true
block_wifi_direct = true
block_screen_capture_devices = true
pause_print_spooler = true
allowed_device_ids = ["USB\\VID_0781&PID_5583*"]   # Explicit institutional whitelist
blocked_device_ids = ["HID\\VID_16C0*"]            # Explicit BadUSB blacklist

[execution]
mode = "AllowlistOnly"                 # Disabled | AllowlistOnly | Denylist
block_virtualization = true            # Terminates wsl.exe, vmwp.exe, VirtualBoxVM.exe, qemu
enforce_bare_metal = false
kiosk_primary_binary = "exam-browser.exe"
auto_respawn_kiosk = true
respawn_delay_ms = 500
poll_interval_ms = 250
max_kill_latency_ms = 1000

[[execution.binaries]]
executable_name = "exam-browser.exe"
description = "Primary Testing Client"

[desktop]
suppress_system_hotkeys = true         # Win, Alt+Tab, Alt+F4, Ctrl+Esc, PrintScreen
disable_task_manager = true
disable_lock_workstation = true
disable_change_password = true
hide_fast_user_switching = true
clear_clipboard_on_focus_loss = true
enable_display_affinity = true         # WDA_MONITOR anti-capture
enable_watermark = true
watermark_text_template = "{HOSTNAME} | {USERNAME} | {TIMESTAMP}"
watermark_opacity = 0.15

[environment]
mute_microphones = true
lock_microphone_mute = true
prevent_sleep_and_display_off = true
max_audio_output_volume_pct = 50

[workspace]
enabled = true
scratchpad_path_template = '%SystemDrive%\LockdownWorkspace'
purge_on_exit = true
max_scratchpad_bytes = 1073741824      # 1 GB

[updates]
block_windows_update = true            # Suspends wuauserv & UsoSvc
pause_bits_service = true              # Suspends BITS
block_delivery_optimization = true     # Suspends DoSvc
suppress_reboot_notifications = true   # Enforces AU NoAutoUpdate/NoAutoReboot

[session]
duration_minutes = 90
warning_milestones_minutes = [15, 5, 1]
post_session_action = "RebootAndRestore"  # RebootAndRestore | MaintainCurrentState | RemainLocked
# break_glass_secret = "<64-char sha256 hex digest>"  # Optional; omitted = disabled
```

---

## 6. References

- [Microsoft WMI: Unified Write Filter WMI Provider](https://learn.microsoft.com/en-us/windows/configuration/unified-write-filter/uwf-wmi-provider)
- [Microsoft Win32: Windows Filtering Platform (WFP)](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)
- [OpenUWF MOF Schema](../mof/openuwf.mof)
