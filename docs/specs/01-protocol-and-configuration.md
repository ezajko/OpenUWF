# OpenUWF Technical Specification: 01 — Shared Protocol & Configuration Models

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-protocol` & Workspace Configuration  
**Target:** Kernel Driver (`openuwf-driver`), Session 0 Service (`openuwf-service`), CLI (`ouwfctl`), GUI (`openuwf-ui`)  

---

## 1. Overview & Objectives

This specification defines the shared binary interfaces, data structures, communication protocols, and configuration schemas governing the OpenUWF workstation immutability suite.

To ensure compliance with the OpenUWF Operational Invariants:
1. **Zero Hardcoding:** All communication endpoints, buffer sizes, timeouts, thresholds, and limits are declared via typed, validated configuration structures.
2. **Deterministic ABI (`#[repr(C)]`):** All structures exchanged across the user-to-kernel boundary (Win32 IOCTLs) feature explicit field alignment, natural padding, and compile-time size/alignment assertions.
3. **`#[no_std]` Native:** The core protocol definitions must compile under `#![no_std]` to permit direct consumption by the Ring 0 kernel filter driver (`openuwf-driver`).
4. **Framed & Type-Safe IPC:** Named Pipe communication between Session 0 (`OpenUWFService.exe`) and user sessions (`ouwfctl.exe`, `OpenUWF-UI.exe`) uses a fixed 16-byte frame header combined with `postcard` binary payload serialization.

---

## 2. Kernel-Mode IOCTL Interface Specification

### 2.1 IOCTL Architecture & Microsoft WDK Standards

Windows I/O Control Codes (IOCTLs) are 32-bit values packed via the `CTL_CODE` macro defined in `<winioctl.h>` and `<wdm.h>`.

$$\text{IOCTL} = (\text{DeviceType} \ll 16) \mid (\text{Access} \ll 14) \mid (\text{Function} \ll 2) \mid \text{Method}$$

- **Device Type (`DeviceType`):** `0x8000` (`FILE_DEVICE_OPENUWF`). In accordance with Microsoft WDK rules, values `0x8000` to `0xFFFF` are reserved for third-party vendors and custom hardware/filter drivers.
- **Function Code Range:** `0x800` to `0x809` (see §7.1 for `0x807`–`0x809`). Values `0x800` through `0xFFF` are reserved for vendor-specific function codes.
- **Transfer Method (`Method`):** `METHOD_BUFFERED` (`0`). The Windows I/O Manager allocates a single system non-paged pool buffer (`Irp->AssociatedIrp.SystemBuffer`) sized to $\max(\text{InputBufferLength}, \text{OutputBufferLength})$. The kernel copies input from user space before dispatching the IRP, and copies output to user space upon completion. This eliminates raw user-mode pointer dereferencing and protects against Time-of-Check to Time-of-Use (TOCTOU) exploits.
- **Access (`Access`):** `FILE_READ_DATA | FILE_WRITE_DATA` (`3`) for state/configuration-modifying calls; `FILE_READ_DATA` (`1`) for telemetry and status polling.

```rust
// Macro equivalent to Microsoft WDK CTL_CODE (with Win32 bitfield masking)
#[inline(always)]
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    ((device_type & 0xFFFF) << 16)
        | ((access & 0x3) << 14)
        | ((function & 0xFFF) << 2)
        | (method & 0x3)
}

pub const FILE_DEVICE_OPENUWF: u32 = 0x8000;
pub const METHOD_BUFFERED: u32 = 0;
pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_READ_WRITE_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA;
```

### 2.2 IOCTL Codes Catalog

| IOCTL Name | Function Code | Access | Input Buffer | Output Buffer | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `IOCTL_OUWF_GET_STATUS` | `0x800` | Read | None (0 B) | `OuwfStatusReply` (64 B) | Queries operational state, boot mode, and volume counts. |
| `IOCTL_OUWF_GET_OVERLAY_STATS` | `0x801` | Read | None (0 B) | `OuwfOverlayStatsReply` (64 B) | Returns byte-accurate Tier 1 (RAM) and Tier 2 (Swap) utilization. |
| `IOCTL_OUWF_SET_NEXT_STATE` | `0x802` | Read/Write | `OuwfSetStateReq` (16 B) | `OuwfBasicReply` (16 B) | Configures protection state for subsequent boot cycles. |
| `IOCTL_OUWF_SET_OVERLAY_CONFIG` | `0x803` | Read/Write | `OuwfOverlayConfigReq` (32 B) | `OuwfBasicReply` (16 B) | Transmits swap file parameters and capacity ceilings. |
| `IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT` | `0x804` | Read/Write | `OuwfExtentReq` (32 B) | `OuwfBasicReply` (16 B) | Registers physical LBA range to bypass write redirection. |
| `IOCTL_OUWF_COMMIT_EXTENTS` | `0x805` | Read/Write | `OuwfExtentReq` (32 B) | `OuwfBasicReply` (16 B) | Synchronously flushes dirty overlay blocks to physical disk. |
| `IOCTL_OUWF_SET_ANTITAMPER` | `0x806` | Read/Write | `OuwfAntiTamperReq` (16 B) | `OuwfBasicReply` (16 B) | Enables or disables driver-level self-defense hooks. |

```rust
pub const IOCTL_OUWF_GET_STATUS: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x800, METHOD_BUFFERED, FILE_READ_DATA);

pub const IOCTL_OUWF_GET_OVERLAY_STATS: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x801, METHOD_BUFFERED, FILE_READ_DATA);

pub const IOCTL_OUWF_SET_NEXT_STATE: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x802, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

pub const IOCTL_OUWF_SET_OVERLAY_CONFIG: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x803, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

pub const IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x804, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

pub const IOCTL_OUWF_COMMIT_EXTENTS: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x805, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);

pub const IOCTL_OUWF_SET_ANTITAMPER: u32 =
    ctl_code(FILE_DEVICE_OPENUWF, 0x806, METHOD_BUFFERED, FILE_READ_WRITE_ACCESS);
```

---

### 2.3 Binary IOCTL Data Structures (`#[repr(C)]`)

All IOCTL structures are 8-byte aligned with zero uninitialized padding bytes.

```rust
pub const OUWF_PROTOCOL_MAGIC: u32 = 0x4F555746; // ASCII "OUWF"
pub const OUWF_PROTOCOL_VERSION: u32 = 1;

/// Common response header returned for basic operations.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfBasicReply {
    pub magic: u32,             // OUWF_PROTOCOL_MAGIC
    pub status_code: u32,       // NTSTATUS or OUWF internal error code
    pub message_id: u32,        // Correlated request ID
    pub _padding: u32,          // Natural 4-byte boundary alignment
}

const _: () = assert!(core::mem::size_of::<OuwfBasicReply>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfBasicReply>() == 4);

/// Telemetry and driver state query response (64-byte cache-line aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfStatusReply {
    pub magic: u32,
    pub protocol_version: u32,
    pub is_active: u32,             // 1 = Protection Active, 0 = Inactive
    pub next_boot_active: u32,      // 1 = Active next boot, 0 = Disabled
    pub thaw_reboots_remaining: u32,// Number of remaining thawed reboots
    pub protected_volume_mask: u32, // Bitmask of drive letters (Bit 2 = C:, Bit 3 = D:, etc.)
    pub uptime_seconds: u64,        // Driver operational uptime
    pub total_read_ops: u64,        // Intercepted read IRP count
    pub total_write_ops: u64,       // Intercepted write IRP count
    pub redirected_write_ops: u64,  // Writes redirected to CoW overlay
    pub _reserved: u64,             // Pads to exact 64-byte boundary
}

const _: () = assert!(core::mem::size_of::<OuwfStatusReply>() == 64);
const _: () = assert!(core::mem::align_of::<OuwfStatusReply>() == 8);

/// Real-time overlay capacity and utilization statistics (64-byte cache-line aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfOverlayStatsReply {
    pub magic: u32,
    pub overlay_type: u32,          // 0 = RAM, 1 = Disk, 2 = Hybrid
    pub tier1_ram_used_bytes: u64,  // Current RAM lookaside consumption
    pub tier1_ram_max_bytes: u64,   // Configured non-paged pool ceiling
    pub tier2_disk_used_bytes: u64, // Current swap file consumption
    pub tier2_disk_max_bytes: u64,  // Total pre-allocated swap file capacity
    pub dirty_radix_nodes: u64,     // Active in-memory LBA translation entries
    pub overflow_drop_count: u64,   // Number of writes rejected due to 100% capacity
    pub _reserved: u64,             // Pads to exact 64-byte boundary
}

const _: () = assert!(core::mem::size_of::<OuwfOverlayStatsReply>() == 64);
const _: () = assert!(core::mem::align_of::<OuwfOverlayStatsReply>() == 8);

/// Request structure to modify next boot protection state.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfSetStateReq {
    pub magic: u32,
    pub enable_protection: u32,     // 1 = Enable, 0 = Disable
    pub thaw_reboots_count: u32,    // N > 0 sets ThawForNReboots
    pub immediate: u32,             // 1 = Disarm in memory immediately (if unlocked)
}

const _: () = assert!(core::mem::size_of::<OuwfSetStateReq>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfSetStateReq>() == 4);

/// Configuration parameters for Tier 1 and Tier 2 storage.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfOverlayConfigReq {
    pub magic: u32,
    pub overlay_type: u32,          // 0 = RAM, 1 = Disk, 2 = Hybrid
    pub tier1_max_bytes: u64,       // RAM limit
    pub tier2_max_bytes: u64,       // Disk swap limit
    pub warning_threshold_pct: u32, // Warning toast trigger percentage (e.g. 80)
    pub critical_reboot_pct: u32,   // Emergency reboot trigger percentage (e.g. 92)
}

const _: () = assert!(core::mem::size_of::<OuwfOverlayConfigReq>() == 32);
const _: () = assert!(core::mem::align_of::<OuwfOverlayConfigReq>() == 8);

/// Physical disk sector extent descriptor for pass-through exclusions or commits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfExtentReq {
    pub magic: u32,
    pub volume_index: u32,          // Target volume index
    pub starting_lba: u64,          // Physical start sector LBA
    pub sector_count: u64,          // Extent length in sectors
    pub flags: u32,                 // Bit 0 = Commit, Bit 1 = Pass-through
    pub _padding: u32,
}

const _: () = assert!(core::mem::size_of::<OuwfExtentReq>() == 32);
const _: () = assert!(core::mem::align_of::<OuwfExtentReq>() == 8);

/// Driver self-defense anti-tamper toggle request.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfAntiTamperReq {
    pub magic: u32,
    pub enable_anti_tamper: u32,    // 1 = Enabled, 0 = Disabled
    pub protect_service_pid: u32,   // Process ID of OpenUWFService.exe
    pub _padding: u32,
}

const _: () = assert!(core::mem::size_of::<OuwfAntiTamperReq>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfAntiTamperReq>() == 4);
```

---

## 3. Session 0 Named Pipe IPC Wire Protocol

### 3.1 Transport & Security Architecture

- **Endpoint:** `\\.\pipe\OpenUWF_IPC` (configurable via `IpcConfig.pipe_name`).
- **Security Descriptor (DACL):** Configured via SDDL allowing only `SYSTEM` and `Administrators`:
  `D:(A;;GA;;;SY)(A;;GA;;;BA)`
  - `(A;;GA;;;SY)`: Allow Generic All to `NT AUTHORITY\SYSTEM`
  - `(A;;GA;;;BA)`: Allow Generic All to `BUILTIN\Administrators`
- **Framing Model:** Every message consists of a fixed 16-byte `IpcHeader` followed by a variable-length binary payload serialized with **`postcard`**.

### 3.2 Fixed 16-Byte Frame Header

```rust
pub const OUWF_IPC_MAGIC: [u8; 4] = *b"OUWF";
pub const OUWF_IPC_VERSION: u16 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcHeader {
    pub magic: [u8; 4],     // b"OUWF"
    pub version: u16,       // 1
    pub message_type: u16,  // Corresponds to IpcMessageType
    pub payload_len: u32,   // Length of the following postcard-serialized bytes
    pub sequence_id: u32,   // Request-response correlation counter
}

const _: () = assert!(core::mem::size_of::<IpcHeader>() == 16);
const _: () = assert!(core::mem::align_of::<IpcHeader>() == 4);

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcMessageType {
    AuthChallenge = 1,
    AuthResponse  = 2,
    Request       = 3,
    Response      = 4,
    Notification  = 5,
}
```

### 3.3 IPC Message Types (Postcard Serialized)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum IpcRequest {
    /// Request a fresh CSPRNG 32-byte challenge nonce + salted PBKDF2 parameters
    RequestAuthChallenge,
    /// Submit HMAC-SHA256 proof computed from PBKDF2-HMAC-SHA256 derived key and challenge nonce
    AuthResponse {
        challenge_nonce: [u8; 32],
        response_mac: [u8; 32],
    },
    /// Query status of filter and protected volumes
    GetStatus,
    /// Query real-time overlay metrics
    GetOverlayTelemetry,
    /// Configure write filter state
    SetProtection {
        enable: bool,
        immediate: bool,
    },
    /// Schedule temporary thaw across N reboots
    ThawForReboots {
        count: u32,
    },
    /// Protect a specific drive letter ('C', 'D', etc.)
    ProtectVolume {
        drive_letter: char,
    },
    /// Unprotect a specific drive letter
    UnprotectVolume {
        drive_letter: char,
    },
    /// Immediately commit dirty blocks for a specific file to disk
    CommitFile {
        file_path: String,
    },
    /// Add persistent exclusion for a path
    AddExclusion {
        path: String,
    },
    /// Remove persistent exclusion
    RemoveExclusion {
        path: String,
    },
    /// Trigger an automated maintenance run
    TriggerMaintenance {
        profile_name: String,
    },
    /// Activate or deactivate classroom exam mode
    SetExamMode {
        active: bool,
        allowed_lms_url: String,
        block_usb_storage: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum IpcResponse {
    /// Operation succeeded without returning data
    Success,
    /// Server-issued challenge nonce and PBKDF2 salt/iteration parameters
    AuthChallenge {
        challenge_nonce: [u8; 32],
        salt: [u8; 16],
        iterations: u32,
    },
    /// Authentication successful with assigned Session Token (15-min TTL)
    Authenticated {
        session_token: [u8; 32],
        ttl_seconds: u64,
    },
    /// Full operational status report
    Status(FilterStatusDto),
    /// Real-time overlay telemetry report
    OverlayTelemetry(OverlayTelemetryDto),
    /// Error status code and descriptive message
    Error {
        code: u32,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterStatusDto {
    pub backend_type: String,       // "NativeMsUwf" or "OpenUwfDriver"
    pub is_currently_protected: bool,
    pub is_next_boot_protected: bool,
    pub thaw_reboots_remaining: u32,
    pub uptime_seconds: u64,
    pub volumes: Vec<VolumeStatusDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeStatusDto {
    pub drive_letter: char,
    pub device_path: String,
    pub is_protected: bool,
    pub active_exclusions_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OverlayTelemetryDto {
    pub overlay_type: u32,
    pub tier1_ram_used_bytes: u64,
    pub tier1_ram_max_bytes: u64,
    pub tier2_disk_used_bytes: u64,
    pub tier2_disk_max_bytes: u64,
    pub usage_percentage: f32,
    pub warning_threshold_percent: u8,
    pub critical_threshold_percent: u8,
}
```

---

## 4. Universal Configuration Schemas (Zero Hardcoding & Dynamic Path Expansion)

Every configuration block supports serialization (TOML/JSON), environment overrides, explicit validation, and documented `Default` implementations.

### 4.1 Strict Prohibition of Hardcoded Drive Letters & Paths
In accordance with the **Zero Hardcoding Mandate**, configuration defaults and user settings **must never hardcode drive letter `C:\` or absolute OS filesystem roots**. Windows installations frequently reside on alternate drive letters (`D:\`, `X:\` in WinPE, dual-boot, or VHD boot).

All filesystem paths in OpenUWF configuration support **System Environment Variable Templates** (e.g. `%SystemDrive%`, `%ProgramData%`, `%SystemRoot%`, `%WINDIR%`). OpenUWF provides safe, deterministic runtime resolution via `expand_system_path()`.

Standard template placeholders:
- `%SystemDrive%`: Target operating system drive letter (e.g. `C:`, `D:`).
- `%ProgramData%`: Centralized application data root (e.g. `%SystemDrive%\ProgramData`).
- `%SystemRoot%`: Operating system root directory (e.g. `%SystemDrive%\Windows`).

### 4.2 Root Configuration (`OpenUwfConfig`)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenUwfConfig {
    #[serde(default)]
    pub protection_mode: ProtectionMode,
    #[serde(default)]
    pub thaw_space: ThawSpaceConfig,
    pub service: ServiceConfig,
    pub overlay: OverlayConfig,
    pub watchdog: WatchdogConfig,
    pub auth: AuthConfig,
    pub maintenance: MaintenanceConfig,
    #[serde(default)]
    pub lockdown: LockdownConfig,
    pub mtls: MtlsConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

impl Default for OpenUwfConfig {
    fn default() -> Self {
        Self {
            protection_mode: ProtectionMode::default(),
            thaw_space: ThawSpaceConfig::default(),
            service: ServiceConfig::default(),
            overlay: OverlayConfig::default(),
            watchdog: WatchdogConfig::default(),
            auth: AuthConfig::default(),
            maintenance: MaintenanceConfig::default(),
            lockdown: LockdownConfig::default(),
            mtls: MtlsConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

impl OpenUwfConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.thaw_space.validate()?;
        self.service.validate()?;
        self.overlay.validate()?;
        self.watchdog.validate()?;
        self.auth.validate()?;
        self.maintenance.validate()?;
        self.lockdown.validate()?;
        self.mtls.validate()?;
        self.telemetry.validate()?;
        Ok(())
    }

    /// Returns `true` when path-based FltMgr exclusions are active (`Uwf` mode).
    pub fn effective_exclusions_enabled(&self) -> bool {
        matches!(self.protection_mode, ProtectionMode::Uwf)
    }
}
```

### 4.2 Subsystem Configurations

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceConfig {
    pub pipe_name: String,
    pub driver_device_name: String,
    pub log_level: String,
    pub max_concurrent_ipc_clients: u32,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            pipe_name: String::from(r"\\.\pipe\OpenUWF_IPC"),
            driver_device_name: String::from(r"\\.\OpenUWFControl"),
            log_level: String::from("info"),
            max_concurrent_ipc_clients: 16,
        }
    }
}

impl ServiceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.pipe_name.is_empty() || !self.pipe_name.starts_with(r"\\.\pipe\") {
            return Err(ConfigError::InvalidValue("pipe_name must start with \\\\.\\pipe\\"));
        }
        if self.max_concurrent_ipc_clients == 0 || self.max_concurrent_ipc_clients > 128 {
            return Err(ConfigError::InvalidValue("max_concurrent_ipc_clients must be between 1 and 128"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OverlayConfig {
    pub overlay_type: u32, // 0 = RAM, 1 = Disk, 2 = Hybrid
    pub tier1_ram_cache_bytes: u64,
    pub tier2_swap_file_bytes: u64,
    pub swap_file_path: String,
    pub warning_threshold_percent: u8,
    pub critical_reboot_threshold_percent: u8,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            overlay_type: 2, // Hybrid
            tier1_ram_cache_bytes: 1024 * 1024 * 1024,      // 1 GB
            tier2_swap_file_bytes: 20 * 1024 * 1024 * 1024, // 20 GB
            swap_file_path: String::from(r"%SystemDrive%\openuwf_swap.bin"),
            warning_threshold_percent: 80,
            critical_reboot_threshold_percent: 92,
        }
    }
}

impl OverlayConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.warning_threshold_percent >= self.critical_reboot_threshold_percent {
            return Err(ConfigError::InvalidValue("warning_threshold must be strictly less than critical_reboot_threshold"));
        }
        if self.critical_reboot_threshold_percent > 98 {
            return Err(ConfigError::InvalidValue("critical_reboot_threshold cannot exceed 98% to prevent BSOD"));
        }
        if self.tier1_ram_cache_bytes < 128 * 1024 * 1024 {
            return Err(ConfigError::InvalidValue("tier1_ram_cache_bytes must be at least 128 MB"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WatchdogConfig {
    pub poll_interval_ms: u64,
    pub critical_reboot_delay_seconds: u32,
    pub enable_toast_notifications: bool,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            poll_interval_ms: 2000,
            critical_reboot_delay_seconds: 60,
            enable_toast_notifications: true,
        }
    }
}

impl WatchdogConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.poll_interval_ms < 250 {
            return Err(ConfigError::InvalidValue("poll_interval_ms cannot be lower than 250ms to prevent CPU saturation"));
        }
        if self.critical_reboot_delay_seconds < 10 {
            return Err(ConfigError::InvalidValue("critical_reboot_delay_seconds must be at least 10s"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthConfig {
    pub session_ttl_seconds: u64,
    pub max_failed_attempts: u32,
    pub lockout_duration_seconds: u64,
    #[serde(default)]
    pub allow_elevated_admin_bypass: bool,
    #[serde(default = "default_pbkdf2_iterations")]
    pub pbkdf2_iterations: u32,
    #[serde(default = "default_challenge_ttl_seconds")]
    pub challenge_ttl_seconds: u64,
    #[serde(default)]
    pub passphrase_hash: Option<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_seconds: 900, // 15 minutes
            max_failed_attempts: 5,
            lockout_duration_seconds: 300, // 5 minutes
            allow_elevated_admin_bypass: false,
            pbkdf2_iterations: 600_000,
            challenge_ttl_seconds: 60,
            passphrase_hash: None,
        }
    }
}

impl AuthConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.session_ttl_seconds == 0 {
            return Err(ConfigError::InvalidValue("session_ttl_seconds must be greater than 0"));
        }
        if self.max_failed_attempts == 0 {
            return Err(ConfigError::InvalidValue("max_failed_attempts must be greater than 0"));
        }
        if self.lockout_duration_seconds == 0 {
            return Err(ConfigError::InvalidValue("lockout_duration_seconds must be greater than 0"));
        }
        if self.challenge_ttl_seconds == 0 {
            return Err(ConfigError::InvalidValue("challenge_ttl_seconds must be greater than 0"));
        }
        if self.pbkdf2_iterations < 10_000 {
            return Err(ConfigError::InvalidValue("pbkdf2_iterations must be at least 10000"));
        }
        if let Some(ref encoded) = self.passphrase_hash {
            PassphraseVerifier::parse(encoded)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaintenanceConfig {
    pub scheduled_cron: String,
    pub jitter_max_seconds: u64,
    pub script_runner_path: String,
    pub execution_timeout_seconds: u64,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            scheduled_cron: String::from("0 2 * * 3"), // 02:00 AM every Wednesday
            jitter_max_seconds: 900,                   // 15 minutes randomized delay
            script_runner_path: String::from(
                r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
            ),
            execution_timeout_seconds: 1800, // 30 minutes
        }
    }
}

impl MaintenanceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.execution_timeout_seconds < 60 {
            return Err(ConfigError::InvalidValue("execution_timeout_seconds must be at least 60s"));
        }
        Ok(())
    }
}

// Note: ExamConfig was superseded by `LockdownConfig` + `LockdownProfile` (Spec 09).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum FleetTransportMode {
    #[default]
    Disabled,
    PskAead,
    Mtls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MtlsConfig {
    pub enabled: bool,
    #[serde(default)]
    pub transport_mode: FleetTransportMode,
    #[serde(default = "default_mtls_listen_address")]
    pub listen_address: String,
    pub listen_port: u16,
    #[serde(default = "default_psk_key_path")]
    pub psk_key_path: String,
    pub ca_certificate_path: String,
    pub server_certificate_path: String,
    pub server_private_key_path: String,
    pub require_client_cert: bool,
    pub allowed_client_common_names: Vec<String>,
}

impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            transport_mode: FleetTransportMode::Disabled,
            listen_address: String::from("0.0.0.0"),
            listen_port: 8443,
            psk_key_path: String::from(r"%ProgramData%\OpenUWF\fleet.key"),
            ca_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\ca.crt"),
            server_certificate_path: String::from(r"%ProgramData%\OpenUWF\certs\node.crt"),
            server_private_key_path: String::from(r"%ProgramData%\OpenUWF\certs\node.key"),
            require_client_cert: true,
            allowed_client_common_names: Vec::new(),
        }
    }
}

impl MtlsConfig {
    /// Returns `true` only when mTLS 1.3 transport is active and client certificate verification is enabled.
    pub fn effective_require_client_cert(&self) -> bool {
        self.enabled && self.transport_mode == FleetTransportMode::Mtls && self.require_client_cert
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.enabled {
            if self.listen_address.trim().is_empty() {
                return Err(ConfigError::MissingRequired("mtls.listen_address"));
            }
            if self.listen_port == 0 {
                return Err(ConfigError::InvalidValue("mTLS listen_port cannot be 0"));
            }
            match self.transport_mode {
                FleetTransportMode::PskAead => {
                    if self.psk_key_path.trim().is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "psk_key_path cannot be empty when PskAead transport is enabled",
                        ));
                    }
                }
                FleetTransportMode::Disabled | FleetTransportMode::Mtls => {
                    if self.ca_certificate_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS ca_certificate_path cannot be empty when mTLS is enabled",
                        ));
                    }
                    if self.server_certificate_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS server_certificate_path cannot be empty when mTLS is enabled",
                        ));
                    }
                    if self.server_private_key_path.is_empty() {
                        return Err(ConfigError::InvalidValue(
                            "mTLS server_private_key_path cannot be empty when mTLS is enabled",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
```

---

## 5. Domain Error Taxonomy (`OuwfError`)

```rust
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum OuwfError {
    #[error("Configuration validation error: {0}")]
    ConfigValidation(#[from] ConfigError),

    #[error("IOCTL execution failure: NTSTATUS {status:#010X}")]
    IoctlFailed { status: u32 },

    #[error("Named pipe transport error: {0}")]
    IpcTransport(String),

    #[error("Serialization / deserialization failure: {0}")]
    Serialization(String),

    #[error("Authentication failed: invalid passphrase or expired session")]
    AuthenticationFailed,

    #[error("Session locked out due to excessive failed authentication attempts")]
    AccountLockedOut,

    #[error("Volume '{0}:' is not available or not recognized as a fixed NTFS/ReFS volume")]
    InvalidVolume(char),

    #[error("Overlay storage exhausted: write rejected with STATUS_DISK_FULL")]
    OverlayExhausted,

    #[error("WMI subsystem error: HRESULT {hresult:#010X} ({message})")]
    WmiError { hresult: i32, message: String },
}

#[derive(Error, Debug, Clone, PartialEq)]
pub enum ConfigError {
    #[error("Invalid configuration setting: {0}")]
    InvalidValue(&'static str),

    #[error("Missing required configuration parameter: {0}")]
    MissingRequired(&'static str),
}
```

---

## 6. Verification & Test Plan

1. **Memory Layout Unit Tests:**
   - Verify `size_of::<T>()` and `align_of::<T>()` for all `#[repr(C)]` IOCTL structures.
   - Verify exact bit alignment of `CTL_CODE` macro outputs against Microsoft `<winioctl.h>` standards.
2. **IPC Round-Trip Serialization Tests:**
   - Round-trip serialization tests for all `IpcRequest` and `IpcResponse` variants via `postcard`.
   - Fuzz testing against `IpcHeader` framing with corrupted lengths and invalid magic bytes.
3. **Configuration Validation Tests:**
   - Test default configurations produce valid states (`validate().is_ok()`).
   - Boundary tests for threshold inversions (`warning >= critical`) and dangerous limits.

---

## 7. Architectural Revisions (2026-11-25 Audit — ADR-013 & ADR-014)

The following amendments supersede earlier conflicting definitions in Sections 2–5:

1. **IOCTL Range & Superblock Extensions:**
   - Function codes span `0x800`–`0x809` (`0x807` `IOCTL_OUWF_SET_SWAP_EXTENTS`, `0x808` `IOCTL_OUWF_READ_SUPERBLOCK`, `0x809` `IOCTL_OUWF_WRITE_SUPERBLOCK`), accompanied by `OuwfSwapExtentDescriptor` (32 B), `OuwfSwapConfigReq` (400 B, align 8, `[OuwfSwapExtentDescriptor; 16]`), `OUWF_SUPERBLOCK_MAGIC`, `OUWF_SUPERBLOCK_VERSION`, and `crc32_ieee()`.
   - In the current v0.1 protocol ABI (`ioctl.rs`), `OuwfBootSuperblock` is a single-slot **512-byte** (`align 8`, `_padding: u32`, `_reserved: [u8; 444]`) `#[repr(C)]` struct. Extending physical storage I/O to 4K-aligned dual-slot A/B format for 4Kn compatibility is `[Deferred: Batch 5 / R-04]`.
2. **IPC Framing, Bounds & Lockdown Variants:**
   - `IpcHeader` framing enforces `OUWF_IPC_FRAME_HEADER_SIZE = 16` and compile-time `OUWF_MAX_PAYLOAD_SIZE = 16 * 1024 * 1024` (plus `payload_len > 0` rejection) inside `encode_frame()` / `decode_header()` / `decode_payload()` *before* payload decoding (`ServiceConfig.max_frame_size_bytes` defaults to 16 MB for service/mTLS stream framing).
   - `IpcRequest` implements `is_privileged(&self) -> bool` (unauthenticated read/auth/break-glass calls return `false`) and includes `ApplyLockdownProfile`, `ReleaseLockdown`, `BreakGlassLockdown`, `QueryLockdownStatus`, `CheckPreFlight`, and `WithSession`. `SetExamMode` and `ExamConfig` were removed and superseded by `LockdownConfig` and `LockdownProfile` (Spec 09).
   - `IpcResponse` includes `AuthChallenge`, `Authenticated`, `LockdownStatus`, and `PreFlightReport`.
3. **Authentication Model (ADR-014 & A-09):**
   - Primary transport identity uses Windows token impersonation (`ImpersonateNamedPipeClient` + `CheckTokenMembership(WinBuiltinAdministratorsSid)`).
   - **Fail-Closed & `allow_elevated_admin_bypass`:** By default (`AuthConfig.allow_elevated_admin_bypass == false`), ALL privileged `IpcRequest` operations (including from local Windows Administrators) require a valid session token issued via salted challenge-response authentication (`IpcRequest::RequestAuthChallenge` -> `IpcResponse::AuthChallenge` -> `IpcRequest::AuthResponse` -> `IpcResponse::Authenticated`). Only when `allow_elevated_admin_bypass == true` AND the caller is verified as an elevated Windows Administrator (`is_elevated_admin == true` via `dispatch_with_elevation`) may a privileged operation bypass session token auth.
   - **Non-Empty Verifier Fail-Closed:** Whenever `allow_elevated_admin_bypass == false` (or `is_elevated_admin == false`), if no valid non-empty salted verifier (`AuthConfig.passphrase_hash`, format `pbkdf2-sha256$<iterations>$<salt_hex_32>$<dk_hex_64>`) is configured, `IpcDispatcher` MUST fail closed (`OuwfError::AuthenticationFailed`) on all authentication handshakes and privileged requests.
   - **Salted PBKDF2-HMAC-SHA256 Challenge-Response:** Unsalted client-side `SHA-256` pass-the-hash is prohibited. `RequestAuthChallenge` issues a single-use CSPRNG 32-byte `challenge_nonce` (bounded active store, TTL `challenge_ttl_seconds`), `salt`, and `iterations`; clients derive `dk = PBKDF2-HMAC-SHA256(passphrase, salt, iterations)` and return `response_mac = HMAC-SHA256(dk, b"OPENUWF-IPC-AUTH-V1" || challenge_nonce)`. Server verification consumes the challenge nonce (single-use even on failure), compares `response_mac` in constant time, and issues a CSPRNG 32-byte `session_token` wrapped via `WithSession { session_token, request }` for privileged `IpcRequest` calls.
4. **`ServiceConfig` & Validation Completeness:**
   - `ServiceConfig` replaces `IpcConfig` and includes `pipe_name`, `telemetry_pipe_name` (read-only status pipe accessible to interactive users), `driver_device_name`, `wmi_namespace`, `profiles_dir` (default `%ProgramData%\OpenUWF\profiles`), `log_level`, `max_concurrent_ipc_clients`, and `max_frame_size_bytes`.
   - `ServiceConfig::validate()` validates `pipe_name != telemetry_pipe_name`, non-empty pipe/device/WMI suffixes, `log_level`, `profiles_dir`, `max_concurrent_ipc_clients > 0`, and `max_frame_size_bytes` (`4096..=64 MiB`).
   - `OverlayConfig::validate()` validates `overlay_type <= 2`, `tier2_swap_file_bytes > 0` when `overlay_type` is 1 or 2, and non-empty `swap_file_path` (`ConfigError::MissingRequired`).
   - `AuthConfig::validate()` validates `session_ttl_seconds > 0`, `max_failed_attempts > 0`, `lockout_duration_seconds > 0`, `challenge_ttl_seconds > 0`, `pbkdf2_iterations >= 10_000`, and optional `passphrase_hash` verifier syntax.
   - `MaintenanceConfig::validate()` validates non-empty `script_runner_path` and `scheduled_cron` (`ConfigError::MissingRequired`) and `execution_timeout_seconds >= 60`.
   - `OpenUwfConfig` includes `protection_mode`, `thaw_space`, `lockdown`, `telemetry`, and `effective_exclusions_enabled()`; `MtlsConfig` includes `FleetTransportMode`, `listen_address`, `psk_key_path`, and `effective_require_client_cert()`.
5. **Domain Errors & `#![forbid(unsafe_code)]`:**
   - `OuwfError` defines `Config(#[from] ConfigError)`, `Protocol(#[from] ProtocolError)`, and `Lockdown(#[from] LockdownError)` (`InvalidVolume` formats `"Volume '{0}:' is not available or not recognized as fixed NTFS/ReFS volume"`).
   - `ConfigError` derives `Debug, Clone, PartialEq, Eq` and provides `InvalidValue` (`"Invalid configuration value: {0}"`) and `MissingRequired` (`"Missing required configuration parameter: {0}"`). `ProtocolError` and `LockdownError` are defined in `error.rs`.
   - `crates/openuwf-protocol` enforces `#![forbid(unsafe_code)]` across the entire crate (replacing raw pointer casts in `crc32_ieee` with safe byte/slice operations).
