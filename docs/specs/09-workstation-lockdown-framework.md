# OpenUWF Technical Specification: 09 — Generalized Workstation Lockdown Framework

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-protocol`, `crates/openuwf-service`, `crates/openuwf-ctl`, `crates/openuwf-ui`  
**Target:** Session 0 System Service, Session 1+ Desktop Shell, Windows 10/11 (Pro, Home, Enterprise)  

---

## 1. Executive Summary & Problem Statement

Workstation state immutability via OpenUWF guarantees clean reboot-to-restore rollback across all Windows editions. However, operational environments such as **academic testing laboratories, public access kiosks, banking/financial teller terminals, cyber defense ranges, and secure multi-tenant workstations** require active runtime isolation and containment while the operating system is running.

### 1.1 The Pitfalls of "Exam Mode" Monoliths
Traditional academic lockdown utilities (e.g., Safe Exam Browser, Respondus LockDown Browser) and proprietary lab management suites (e.g., Faronics Anti-Executable, Deep Freeze Kiosk) treat workstation restriction as an inflexible, hardcoded, exam-specific silo. This approach introduces major engineering and operational deficiencies:
1. **Domain Inflexibility:** Features like USB blocking or network restriction cannot be repurposed for public library terminals, conference presentation systems, or secure developer sandboxes.
2. **Hardcoded Configurations:** Binary allowlists, timeout values, network URLs, and display resolutions are frequently hardcoded or locked behind proprietary cloud dashboards.
3. **Fragile Host Hooks:** User-mode only hooks are easily bypassed via secondary virtualized subsystems (WSL2, Hyper-V, Sandboxie), secondary monitors, hardware capture cards, or network side-channels (DoH/DoT).

### 1.2 The Generalized Lockdown Framework Solution
OpenUWF addresses these challenges by introducing a **modular, profile-driven Workstation Lockdown Framework**.

Rather than treating lockdown as a monolithic "Exam Mode", OpenUWF abstracts restriction into **eight orthogonal enforcement subdomains**. Specific operating scenarios (such as an academic exam, a public library kiosk, or a local software lab) are defined purely as declarative, typed configuration profiles (`LockdownProfile`) deserializable from TOML or JSON:

$$\text{LockdownProfile} = \langle \mathcal{N}_{\text{Net}}, \mathcal{P}_{\text{Periph}}, \mathcal{E}_{\text{Exec}}, \mathcal{D}_{\text{Desktop}}, \mathcal{G}_{\text{Env}}, \mathcal{W}_{\text{Work}}, \mathcal{U}_{\text{Update}}, \mathcal{S}_{\text{Session}} \rangle$$

All parameters strictly adhere to the **Zero Hardcoding Mandate**, guaranteeing that paths, ports, timeouts, thresholds, and limits are configurable with validated defaults.

---

## 2. Architecture & Subdomain Decomposition

The Lockdown Framework is managed in Session 0 by `OpenUWFService.exe` and coordinated with Session 1+ user desktop sessions through secured IPC.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Declarative Profile (TOML)                        │
│                (e.g., academic-exam.toml, public-kiosk.toml)                 │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Deserialization & Validation
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│             LockdownCoordinator (Session 0 - OpenUWFService.exe)             │
│                     State: UNLOCKED  <───>  LOCKED                          │
└─┬──────┬──────────┬──────────┬──────────┬──────────┬──────────┬───────────┬─┘
  │      │          │          │          │          │          │           │
  ▼      ▼          ▼          ▼          ▼          ▼          ▼           ▼
┌────┐┌──────┐ ┌──────────┐┌──────────┐┌──────────┐┌──────────┐┌──────┐ ┌────────────┐
│1.1 ││1.2   │ │1.3       ││1.4       ││1.5       ││1.6       ││1.7   │ │1.8         │
│Net ││Periph│ │Process   ││Desktop   ││Environ-  ││Workspace ││Update│ │Session     │
│WFP ││PnP   │ │Sentinel  ││Shell/Hook││ment/Audio││Scratchpad││Svc/AU│ │State/Timer │
└────┘└──────┘ └──────────┘└──────────┘└──────────┘└──────────┘└──────┘ └────────────┘
```

---

## 3. Subdomain Specifications & Enforcement Mechanics

### 3.1 Subdomain 1.1: Network Containment Engine (WFP)
Enforces Layer 3 and Layer 4 stateful packet inspection using the Windows Filtering Platform (`fwpmu.dll`).

1. **Traffic Filter Modes:**
   - `AllowAll`: Engine is dormant.
   - `BlockAllExceptWhitelist`: Default outbound and inbound action is `FWP_ACTION_BLOCK`. Only explicit IP CIDRs, FQDN caches, and essential system ports are permitted.
   - `BlockBlacklisted`: Default outbound is permitted; configured subnets or ports are dropped.
2. **DNS Hardening & Anti-Bypass Shield:**
   - Forces all DNS resolution through designated local DNS servers (UDP/TCP 53).
   - **DoH / DoT Suppression:** Explicitly blocks outbound traffic to well-known public DNS-over-HTTPS and DNS-over-TLS endpoints (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9` on TCP 443 / TCP 853) to prevent bypassing local filtering.
3. **Lateral Network Isolation (LAN Peer-to-Peer Block):**
   - Automatically drops LLMNR (port 5355), NetBIOS Name/Datagram Service (ports 137, 138), mDNS (port 5353), and subnet multicast/broadcast traffic, isolating workstations in the same room.
4. **Tunnel & Proxy Suppression:**
   - Blocks standard VPN ports (WireGuard UDP 51820, OpenVPN UDP 1194, IPsec IKEv2 UDP 500/4500) and proxy listener ports.

### 3.2 Subdomain 1.2: Peripheral & Hardware Policy Engine
Controls external hardware interfaces through Windows SetupAPI and PnP device notifications.

1. **USB Storage Device Interception:**
   - Registers for `GUID_DEVINTERFACE_DISK` notifications.
   - Intercepts and rejects USB Mass Storage Class (`USBSTOR`) device instantiation.
   - Strictly preserves Human Interface Devices (HID keyboards, mice, trackballs, assistive tech) and audio output devices.
2. **Display Topology & Capture Card Guard:**
   - Queries display topologies using `EnumDisplayMonitors` and `EnumDisplayDevicesW`.
   - In single-display mode: detects secondary monitors, projector links, virtual display drivers, or HDMI capture cards (e.g., Elgato, Cam Link). Blanks unauthorized secondary displays or fails lockdown initialization.
3. **Wireless & External Interfaces:**
   - Blocks Bluetooth Object Exchange (OBEX) and Personal Area Networking (PAN).
   - Blocks Wi-Fi Direct (Virtual Wi-Fi adapter ad-hoc grouping).
   - Intercepts or disables the Windows Print Spooler (`spoolsv.exe`).

### 3.3 Subdomain 1.3: Process Sentinel & Execution Containment Engine
Monitors process creation in real-time, executing policy containment.

1. **Execution Modes:**
   - `AllowlistOnly`: Only explicitly declared binaries (by basename, path template, or SHA-256 hash) may execute. All other process creation attempts are terminated within 50 ms.
   - `Denylist`: Prohibited binaries (chat clients, debuggers, screen recorders, cheating utilities) are terminated upon creation.
   - `Disabled`: No process interception active.
2. **Virtualization & Subsystem Containment (Anti-VM / Anti-WSL):**
   - Detects and halts execution of virtualization processes: `vmwp.exe` (Hyper-V), `wsl.exe` / `vmmem` (WSL2), `WindowsSandboxClient.exe`, `VirtualBoxVM.exe`, `vmware-vmx.exe`.
   - Optional bare-metal enforcement check: Inspects CPUID hypervisor bit and SMBIOS strings to verify the workstation is running on physical hardware.
3. **Kiosk Process Watchdog:**
   - In kiosk profiles, monitors the primary allowlisted application. If the process exits unexpectedly, the watchdog automatically restarts it within a configurable timeout.

### 3.4 Subdomain 1.4: Desktop Shell & User Input Containment Engine
Enforces desktop user interface containment in user sessions.

1. **Low-Level Keyboard Hook (`WH_KEYBOARD_LL`):**
   - Implemented in `OpenUWF-UI.exe` or session helper.
   - Intercepts and swallows: `WinKey`, `Alt+Tab`, `Alt+F4`, `Ctrl+Esc`, `Ctrl+Shift+Esc`, `Alt+Space`, and `PrintScreen` (`VK_SNAPSHOT`).
2. **System Policy Configuration:**
   - Programmatically enforces policies under `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System`:
     - `DisableTaskMgr = 1`
     - `DisableLockWorkstation = 1`
     - `DisableChangePassword = 1`
     - `HideFastUserSwitching = 1`
3. **Display Affinity & Anti-Screen Capture:**
   - Calls `SetWindowDisplayAffinity(hwnd, WDA_MONITOR)` on the active shell/exam window. DWM renders the window as solid black to all screen-capture software (OBS Studio, Snipping Tool, Discord screen share).
4. **Clipboard Quarantine:**
   - Automatically empties the clipboard (`EmptyClipboard`) on window focus loss.
5. **On-Screen Security Watermark:**
   - Renders a semi-transparent watermark containing machine hostname, logged-in user, and active timestamp across the screen to deter physical smartphone photography.

### 3.5 Subdomain 1.5: Environmental & Hardware Privacy Guard Engine
Manages system hardware states for session integrity.

1. **Microphone Mute Enforcement:**
   - Uses Windows Core Audio APIs (`IAudioEndpointVolume::SetMute`) to mute all audio recording endpoints. Automatically re-mutes if unmuted by an application.
2. **Power & Sleep Interception:**
   - Calls `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)` to prevent standby, sleep, screensavers, or lid-close sleep actions.
3. **Pre-Flight Readiness Check:**
   - Provides a diagnostic pre-check (`ouwfctl lock check --profile <NAME>`) verifying write filter status, peripheral compliance, absence of prohibited processes, and gateway connectivity.

### 3.6 Subdomain 1.6: Ephemeral Workspace Ingress & Egress Engine
Facilitates controlled student/user file handling for technical exams and coding labs.

1. **Scratchpad Workspace:**
   - Dynamically provisions a clean working directory (e.g., `%SystemDrive%\LockdownWorkspace`) with no hardcoded paths.
2. **Asset Ingress (Seeding):**
   - Automatically extracts initial project templates or instructions from a local archive or network share.
3. **Asset Egress (Submission & Archiving):**
   - Upon session release, compresses the scratchpad into an encrypted SHA-256 tagged ZIP archive, transmits it to a configured HTTP/WebDAV/SMB endpoint, and purges the directory prior to the write filter reboot-restore.

### 3.7 Subdomain 1.7: System Update Containment Engine
Controls Windows Update, Delivery Optimization, and Background Transfer services to prevent overlay bloat and mid-session reboots.

1. **Service Control Manager (SCM) State Suspension:**
   - Temporarily sets start types to `SERVICE_DISABLED` or stops active background tasks for:
     - `wuauserv` (Windows Update Agent)
     - `UsoSvc` (Update Session Orchestrator)
     - `BITS` (Background Intelligent Transfer Service)
     - `DoSvc` (Delivery Optimization)
2. **Registry AU Policy Enforcement:**
   - Enforces key values under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`:
     - `NoAutoUpdate = 1`
     - `AUOptions = 1` (Never check for updates)
     - `NoAutoRebootWithLoggedOnUsers = 1` (Prevents forced restarts with active users)
3. **Bandwidth & Overlay Saturation Shield:**
   - Prevents multi-gigabyte cumulative update downloads from filling the write-filter overlay or creating reboot rollback loops.

### 3.8 Subdomain 1.8: Session State Machine & Security Telemetry
Coordinates state transitions and tamper auditing.

```
       ┌──────────┐
       │ Unlocked │
       └────┬─────┘
            │ ApplyProfile(profile)
            ▼
       ┌──────────┐ Pre-flight fails
       │Validating├─────────────────┐
       └────┬─────┘                 │
            │ Pre-flight passes     │
            ▼                       │
       ┌──────────┐                 │
       │  Locked  │                 │
       └──┬─┬─┬───┘                 │
          │ │ │                     │
 Timeout  │ │ │ Break-Glass         │
 Expired  │ │ │ Token               │
          │ │ └───────────┐         │
          │ │ Release     │         │
          │ │ Normal      │         │
          ▼ ▼             ▼         ▼
     ┌───────────┐ ┌────────────┐ ┌──────────┐
     │Terminating│ │ BreakGlass │ │ Unlocked │
     └─────┬─────┘ └──────┬─────┘ └──────────┘
           │              │
           ▼              ▼
     [Reboot / Restore / Maintain]
```

---

## 4. Rust Data Contracts & Configuration Structures

The following typed structures are placed in `crates/openuwf-protocol/src/lockdown/`:

### 4.1 Root Profile: `LockdownProfile`

```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockdownProfile {
    pub name: String,
    pub description: String,
    pub network: NetworkPolicy,
    pub peripherals: PeripheralPolicy,
    pub execution: ExecutionPolicy,
    pub desktop: DesktopPolicy,
    pub environment: EnvironmentPolicy,
    pub workspace: WorkspacePolicy,
    pub updates: UpdatePolicy,
    pub session: SessionPolicy,
}
```

### 4.2 Network Policy Contracts (`network.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TrafficFilterMode {
    #[default]
    AllowAll,
    BlockAllExceptWhitelist,
    BlockBlacklisted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub protocol: TransportProtocol,
    pub port: u16,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub mode: TrafficFilterMode,
    pub allowed_hosts: Vec<String>,
    pub allowed_subnets: Vec<String>,
    pub allowed_port_rules: Vec<PortRule>,
    #[serde(default)]
    pub blocked_hosts: Vec<String>,
    #[serde(default)]
    pub blocked_subnets: Vec<String>,
    #[serde(default)]
    pub blocked_port_rules: Vec<PortRule>,
    pub block_doh_dot: bool,
    pub isolate_lan: bool,
    pub block_vpn: bool,
    pub internal_dns_servers: Vec<String>,
    pub wfp_sublayer_weight: u16,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            mode: TrafficFilterMode::AllowAll,
            allowed_hosts: Vec::new(),
            allowed_subnets: Vec::new(),
            allowed_port_rules: vec![
                PortRule { protocol: TransportProtocol::All, port: 53, description: String::from("DNS Query") },
                PortRule { protocol: TransportProtocol::Tcp, port: 80, description: String::from("HTTP Web") },
                PortRule { protocol: TransportProtocol::Tcp, port: 443, description: String::from("HTTPS Secure Web") },
                PortRule { protocol: TransportProtocol::Udp, port: 123, description: String::from("NTP Time Sync") },
            ],
            blocked_hosts: Vec::new(),
            blocked_subnets: Vec::new(),
            blocked_port_rules: Vec::new(),
            block_doh_dot: true,
            isolate_lan: true,
            block_vpn: true,
            internal_dns_servers: Vec::new(),
            wfp_sublayer_weight: 0x8000,
        }
    }
}
```

### 4.3 Peripheral Policy Contracts (`peripheral.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DisplayTopologyPolicy {
    #[default]
    AllowAny,
    EnforceSingleDisplay,
    EnforceMirrorOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeripheralPolicy {
    pub block_usb_storage: bool,
    pub allow_hid_devices: bool,
    pub display_policy: DisplayTopologyPolicy,
    pub block_bluetooth_transfer: bool,
    pub block_wifi_direct: bool,
    pub block_print_spooler: bool,
    pub pnp_check_interval_ms: u32,
    #[serde(default)]
    pub allowed_device_ids: Vec<String>,
    #[serde(default)]
    pub blocked_device_ids: Vec<String>,
    #[serde(default = "default_allowed_usb_classes")]
    pub allowed_usb_classes: Vec<u8>,
    #[serde(default = "default_blocked_usb_classes")]
    pub blocked_usb_classes: Vec<u8>,
}

impl Default for PeripheralPolicy {
    fn default() -> Self {
        Self {
            block_usb_storage: true,
            allow_hid_devices: true,
            display_policy: DisplayTopologyPolicy::EnforceSingleDisplay,
            block_bluetooth_transfer: true,
            block_wifi_direct: true,
            block_print_spooler: true,
            pnp_check_interval_ms: 1000,
            allowed_device_ids: Vec::new(),
            blocked_device_ids: Vec::new(),
            allowed_usb_classes: vec![USB_CLASS_HID, USB_CLASS_AUDIO],
            blocked_usb_classes: vec![USB_CLASS_MASS_STORAGE],
        }
    }
}
```

### 4.4 Execution Policy Contracts (`process.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExecutionContainmentMode {
    #[default]
    Disabled,
    AllowlistOnly,
    Denylist,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoredBinary {
    pub executable_name: String,
    pub path_pattern: Option<String>,
    pub expected_sha256: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub mode: ExecutionContainmentMode,
    pub binaries: Vec<MonitoredBinary>,
    pub block_virtualization: bool,
    pub enforce_bare_metal: bool,
    pub kiosk_primary_binary: Option<String>,
    pub auto_respawn_kiosk: bool,
    pub respawn_delay_ms: u32,
    pub poll_interval_ms: u32,
    pub max_kill_latency_ms: u32,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            mode: ExecutionContainmentMode::Disabled,
            binaries: Vec::new(),
            block_virtualization: true,
            enforce_bare_metal: false,
            kiosk_primary_binary: None,
            auto_respawn_kiosk: false,
            respawn_delay_ms: 1000,
            poll_interval_ms: 100,
            max_kill_latency_ms: 50,
        }
    }
}
```

### 4.5 Desktop Policy Contracts (`desktop.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopPolicy {
    pub suppress_system_hotkeys: bool,
    pub disable_task_manager: bool,
    pub disable_lock_workstation: bool,
    pub disable_change_password: bool,
    pub hide_fast_user_switching: bool,
    pub clear_clipboard_on_focus_loss: bool,
    pub enable_display_affinity: bool,
    pub enable_watermark: bool,
    pub watermark_text_template: String,
    pub watermark_opacity: f32,
}

impl Default for DesktopPolicy {
    fn default() -> Self {
        Self {
            suppress_system_hotkeys: true,
            disable_task_manager: true,
            disable_lock_workstation: true,
            disable_change_password: true,
            hide_fast_user_switching: true,
            clear_clipboard_on_focus_loss: true,
            enable_display_affinity: true,
            enable_watermark: false,
            watermark_text_template: String::from("{HOSTNAME} | {USERNAME} | {TIMESTAMP}"),
            watermark_opacity: 0.15,
        }
    }
}
```

### 4.6 Environment Policy Contracts (`environment.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentPolicy {
    pub mute_microphones: bool,
    pub lock_microphone_mute: bool,
    pub prevent_sleep_and_display_off: bool,
    pub max_audio_output_volume_pct: Option<u8>,
}

impl Default for EnvironmentPolicy {
    fn default() -> Self {
        Self {
            mute_microphones: true,
            lock_microphone_mute: true,
            prevent_sleep_and_display_off: true,
            max_audio_output_volume_pct: None,
        }
    }
}
```

### 4.7 Workspace Policy Contracts (`workspace.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePolicy {
    pub enabled: bool,
    pub scratchpad_path_template: String,
    pub seed_archive_source: Option<String>,
    pub submission_endpoint: Option<String>,
    pub purge_on_exit: bool,
    pub max_scratchpad_bytes: u64,
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            scratchpad_path_template: String::from(r"%SystemDrive%\LockdownWorkspace"),
            seed_archive_source: None,
            submission_endpoint: None,
            purge_on_exit: true,
            max_scratchpad_bytes: 10 * 1024 * 1024 * 1024, // 10 GB limit
        }
    }
}
```

### 4.8 System Update Policy Contracts (`update.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePolicy {
    pub block_windows_update: bool,
    pub pause_bits_service: bool,
    pub block_delivery_optimization: bool,
    pub suppress_reboot_notifications: bool,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            block_windows_update: true,
            pause_bits_service: true,
            block_delivery_optimization: true,
            suppress_reboot_notifications: true,
        }
    }
}
```

### 4.9 Session Policy & State Contracts (`session.rs`, `state.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BreakGlassAuthMethod {
    #[default]
    AdminPassphrase,
    ProctorPin,
    TotpToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PostSessionAction {
    #[default]
    RebootAndRestore,
    MaintainCurrentState,
    RemainLocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub duration_minutes: u32,
    pub warning_milestones_minutes: Vec<u32>,
    pub break_glass_auth: BreakGlassAuthMethod,
    pub break_glass_secret: Option<String>,
    pub post_session_action: PostSessionAction,
    pub tick_interval_seconds: u32,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            duration_minutes: 0,
            warning_milestones_minutes: vec![15, 5, 1],
            break_glass_auth: BreakGlassAuthMethod::AdminPassphrase,
            break_glass_secret: None,
            post_session_action: PostSessionAction::RebootAndRestore,
            tick_interval_seconds: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LockdownState {
    Unlocked,
    Validating {
        profile_name: String,
    },
    Locked {
        profile_name: String,
        started_at_utc: u64,
        expires_at_utc: Option<u64>,
    },
    BreakGlass {
        profile_name: String,
        unlocked_by: String,
        timestamp_utc: u64,
    },
    Terminating {
        profile_name: String,
        action: PostSessionAction,
    },
}
```

---

## 5. Core Engine Trait Abstractions

In `crates/openuwf-service/src/lockdown/traits.rs`:

```rust
use openuwf_protocol::lockdown::*;

pub trait NetworkContainmentEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &NetworkPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait PeripheralControlEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &PeripheralPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait ProcessSentinelEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &ExecutionPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait DesktopShellEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &DesktopPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait EnvironmentGuardEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &EnvironmentPolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait WorkspaceManager: Send + Sync {
    fn initialize_scratchpad(&self, policy: &WorkspacePolicy) -> Result<std::path::PathBuf, LockdownError>;
    fn package_and_submit(&self, policy: &WorkspacePolicy) -> Result<String, LockdownError>;
    fn purge_scratchpad(&self, policy: &WorkspacePolicy) -> Result<(), LockdownError>;
}

pub trait UpdateContainmentEngine: Send + Sync {
    fn apply_policy(&mut self, policy: &UpdatePolicy) -> Result<(), LockdownError>;
    fn clear_policy(&mut self) -> Result<(), LockdownError>;
}

pub trait PreFlightChecker: Send + Sync {
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError>;
}

pub trait LockdownCoordinator: Send + Sync {
    fn current_state(&self) -> LockdownState;
    fn active_profile(&self) -> Option<LockdownProfile>;
    fn apply_profile(&mut self, profile: LockdownProfile) -> Result<(), LockdownError>;
    fn release(&mut self, auth_token: Option<&str>) -> Result<(), LockdownError>;
    fn break_glass(&mut self, secret: &str) -> Result<(), LockdownError>;
    fn tick(&mut self, current_time_utc: u64) -> Result<SessionTickOutcome, LockdownError>;
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError>;
    fn violations(&self) -> Vec<SessionViolation>;
}
```

---

## 6. IPC Protocol Extensions

Variants added to `IpcRequest` and `IpcResponse` in `crates/openuwf-protocol/src/ipc.rs`:

```rust
// In IpcRequest:
ApplyLockdownProfile {
    profile: LockdownProfile,
},
ReleaseLockdown {
    auth_token: Option<String>,
},
BreakGlassLockdown {
    secret: String,
},
QueryLockdownStatus,
CheckPreFlight {
    profile: LockdownProfile,
},

// In IpcResponse (ApplyLockdownProfile & ReleaseLockdown return IpcResponse::Success):
LockdownStatus {
    state: LockdownState,
    active_profile: Option<LockdownProfile>,
    seconds_remaining: Option<u64>,
},
PreFlightReport(PreFlightReport),
```

---

## 7. WMI Management Schema (`root\openuwf`)

The following modular class is registered via `mof/openuwf.mof` (with `OpenUwfWmiDispatcher` returning `Id = "OpenUWF_Lockdown"`):

```mof
[
    dynamic,
    provider("OpenUwfWmiProvider"),
    Description("OpenUWF Workstation Lockdown and Security Framework Management")
]
class OpenUWF_Lockdown
{
    [key, read, Description("Unique singleton identifier")]
    String Id;

    [read, Description("Current lockdown state: UNLOCKED, VALIDATING, LOCKED, BREAK_GLASS, TERMINATING")]
    String State;

    [read, Description("Name of currently applied LockdownProfile (if active)")]
    String ActiveProfile;

    [read, Description("Seconds remaining for current timed session (0 if indefinite)")]
    UInt32 SecondsRemaining;

    [Description("Applies a named or custom lockdown profile")]
    UInt32 ApplyProfile(
        [in, Description("Target profile name or raw TOML/JSON configuration")] String ProfilePayload
    );

    [Description("Releases active lockdown session with administrative credentials")]
    UInt32 ReleaseLockdown(
        [in, Description("Optional authorization token or passphrase")] String AuthToken
    );

    [Description("Emergency break-glass unlock via proctor PIN or TOTP")]
    UInt32 BreakGlass(
        [in, Description("Emergency secret or one-time token")] String Secret
    );

    [Description("Executes pre-flight compliance check against profile")]
    UInt32 CheckReadiness(
        [in, Description("Profile to validate against")] String ProfilePayload,
        [out, Description("JSON serialized pre-flight verification report")] String ReportJson
    );
};
```

---

## 8. CLI User Experience (`ouwfctl lock`)

The administrative CLI is extended with the `lock` command tree:

```text
ouwfctl lock [SUBCOMMAND] [OPTIONS]

SUBCOMMANDS:
  apply      Apply a declarative lockdown profile (from file or profile store)
  release    Release the currently active lockdown session
  status     Query live lockdown state, active profile, and timer
  check      Execute pre-flight compliance check without applying profile
  break-glass Perform emergency offline override unlock
  list       List pre-configured profiles in the profile repository
```

### 8.1 Example Terminal Output: `ouwfctl lock status`

```text
================================================================================
  OpenUWF Workstation Lockdown Status v1.0.0
================================================================================
  Status               : LOCKED (Session Active)
  Active Profile       : academic-exam (Strict LMS Exam Lockdown)
  Elapsed Time         : 00:42:15
  Remaining Time       : 00:47:45 (Expires at 16:30:00 UTC)
  
[SUBDOMAIN ENFORCEMENT SUMMARY]
  Network Containment  : ACTIVE (Mode: BlockAllExceptWhitelist, 2 hosts allowed)
  Peripheral Control   : ACTIVE (USB Storage BLOCKED, Single Display ENFORCED)
  Process Sentinel     : ACTIVE (Mode: AllowlistOnly, 3 binaries permitted)
  Desktop Containment  : ACTIVE (Hotkeys SUPPRESSED, TaskMgr DISABLED)
  Environment Guard    : ACTIVE (Microphone MUTED, Sleep SUPPRESSED)
  Workspace Manager    : ACTIVE (Scratchpad: C:\LockdownWorkspace)
================================================================================
```

---

## 9. Verification & Architectural Decision Record

This specification is recorded as **ADR-012: Generalized Workstation Lockdown Framework & Profile-Driven Containment** in `.agents/overview.md`.

All implementations must follow strict TDD, zero hardcoding, zero warnings, and `#![forbid(unsafe_code)]` in all pure user-mode crates (`openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, `openuwf-ui`), with Win32 FFI isolated in `crates/openuwf-win32` (ADR-014).

---

## 10. Architectural Revisions & Current Implementation Status (2026-12-01 Audit — ADR-014 / A-13)

1. **Session 0 vs. Session 1 Enforcement Split (`[Deferred: Batch 5 / R-03]` for native Win32/WFP/SetupAPI calls):**
   - **Session 0 (`openuwf-service` via `openuwf-win32`):** Host policy compilers and simulation engines validate and build rule plans; native Win32 bindings (`fwpmu.dll` WFP filters + DNS IP resolution of `allowed_hosts`, SetupAPI PnP notifications + `EnforceMirrorOnly` display topology, `ProcessSentinel` live termination + CPUID bare-metal check, `HKLM`/`HKEY_USERS\<SID>` desktop & power policies, Windows Update SCM/task containment) are `[Deferred: Batch 5 / R-03]`.
   - **Session 1 (`openuwf-ui` via `openuwf-win32`):** Desktop policy logic checks `Ctrl+Shift+Esc` in `is_hotkey_intercepted_full`; live `WH_KEYBOARD_LL`, `EmptyClipboard()`, `SetWindowDisplayAffinity(WDA_MONITOR)`, and watermark rendering are `[Deferred: Batch 5 / R-03]`.
2. **Windows Update Containment (`update.rs`):**
   - Currently lists `wuauserv`, `UsoSvc`, `BITS`, `DoSvc` in `WindowsUpdateController`; suppressing **`WaaSMedicSvc`** and disabling `\Microsoft\Windows\UpdateOrchestrator` + `WaaSMedic` scheduled tasks is scheduled for Batch 5 Windows adapter wiring (`R-03`) — `Policies\WindowsUpdate\AU` registry keys alone are ignored on Windows Home SKUs.
3. **Break-Glass, Release & `Terminating` State Machine Security:**
   - `BreakGlass`: `SessionPolicy` stores `break_glass_secret` (SHA-256 hex digest recommended; shipped profiles omit it so break-glass defaults to **disabled**). `SessionPolicy::validate()` rejects empty or placeholder strings (e.g., `"replace_with_sha256_hex_digest"`). Verification uses constant-time comparison; if `break_glass_secret` is `None`, break-glass unlock returns `LockdownError::Unauthorized`.
   - `release(auth_token)`: while in `Locked`, validates `auth_token` in constant time against `break_glass_secret` whenever configured (failing closed with `LockdownError::Unauthorized` and logging a `SessionViolation` on missing/wrong token); rejects non-`None` tokens when no secret is configured; allows administrative finalization when `Terminating` or `BreakGlass`.
   - `tick()` & `Terminating`: `apply_profile` validates via `StandardPreFlightChecker` (currently checks static schema validation + `expand_system_path`; live OS hardware/network checks are `[Deferred: Batch 5 / R-03]`) and enforces rollback on mid-sequence failure. On timer expiration in `tick()`, `StandardLockdownCoordinator` transitions to `LockdownState::Terminating { profile_name, action }` and returns `SessionTickOutcome::SessionExpired(action)` (`DefaultWorkspaceManager::package_and_submit()` currently writes a SHA-256 manifest marker; encrypted ZIP packaging, OS `PostSessionAction` execution, and subdomain teardown before exit are pending finalization/Batch 5).
4. **Policy Contract, Containment Hardening & Repository Safety:**
   - `NetworkPolicy` defines `allowed_port_rules`, `blocked_hosts`, `blocked_subnets`, `blocked_port_rules`, and `wfp_sublayer_weight` (`0x8000`). In `BlockAllExceptWhitelist`, `allowed_port_rules` MUST only permit ports scoped to explicit whitelisted CIDRs (never wildcard `remote_ip: None`), invalid CIDRs or `internal_dns_servers` fail closed during `compile_rules()`, URL scheme stripping (`http://` / `https://`) is ASCII case-insensitive, and `block_doh_dot` blocks both TCP and UDP (HTTP/3 QUIC / DoQ) ports `443`/`853` across both IPv4 and IPv6 public resolvers. (`allowed_hosts` are carried into `HostContainmentPlan.browser_url_allowlist`; OS DNS resolution in `compile_rules` awaits Batch 5 `R-03`).
   - `DesktopShellEngine` intercepts `Ctrl+Shift+Esc` (`is_hotkey_intercepted_full`) whenever `suppress_system_hotkeys` OR `disable_task_manager` is enabled.
   - `DefaultWorkspaceManager` inspects paths using `symlink_metadata` and refuses symlinks/junctions across scratchpad initialization, size/hash calculation, recursive seeding, and purging.
   - `ProfileRepository::load_profile` confines lookups strictly to single-component profile names inside canonicalized `profiles_dir` (rejecting path separators, `..`, symlinks escaping `profiles_dir`, and arbitrary external file paths). (`OpenUWF_Lockdown` WMI `ApplyProfile` / `CheckReadiness` repository/JSON alignment is queued in `A-15`).
   - Canonical names match code: `allowed_port_rules`, `allow_hid_devices`, `IpcRequest::BreakGlassLockdown`, and `LockdownCoordinator::{active_profile, check_readiness, violations, tick(...) -> Result<SessionTickOutcome, LockdownError>}`.
   - Placing `%SystemDrive%\LockdownWorkspace` on an excluded path (via Minifilter, ADR-013) or dedicated volume (`ThawSpace`) is recommended to avoid overlay exhaustion (optional `WorkspacePolicy` `encryption_key_id`/`archive_format` ZIP fields are deferred until Batch 5 workspace egress).
