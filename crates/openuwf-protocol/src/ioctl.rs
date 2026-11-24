//! Win32 IOCTL codes and #[repr(C)] binary data contracts
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

/// Computes a standard Win32 32-bit I/O Control Code (equivalent to Microsoft WDK CTL_CODE macro).
///
/// Format: `(DeviceType << 16) | (Access << 14) | (Function << 2) | Method`
#[inline(always)]
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

// Win32 Standard Device and Access Constants
pub const FILE_DEVICE_OPENUWF: u32 = 0x8000;
pub const METHOD_BUFFERED: u32 = 0;
pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_READ_WRITE_ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA;

// Protocol Version & Magic Identifiers
pub const OUWF_PROTOCOL_MAGIC: u32 = 0x4F555746; // ASCII "OUWF"
pub const OUWF_PROTOCOL_VERSION: u32 = 1;

// IOCTL Definitions (Function range 0x800 - 0x806)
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

/// Common response header returned for basic operations.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfBasicReply {
    pub magic: u32,
    pub status_code: u32,
    pub message_id: u32,
    pub _padding: u32,
}

impl Default for OuwfBasicReply {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfBasicReply>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfBasicReply>() == 4);

/// Telemetry and driver state query response (64-byte cache-line aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfStatusReply {
    pub magic: u32,
    pub protocol_version: u32,
    pub is_active: u32,
    pub next_boot_active: u32,
    pub thaw_reboots_remaining: u32,
    pub protected_volume_mask: u32,
    pub uptime_seconds: u64,
    pub total_read_ops: u64,
    pub total_write_ops: u64,
    pub redirected_write_ops: u64,
    pub _reserved: u64, // Pads to exact 64-byte boundary
}

impl Default for OuwfStatusReply {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            protocol_version: OUWF_PROTOCOL_VERSION,
            is_active: 0,
            next_boot_active: 0,
            thaw_reboots_remaining: 0,
            protected_volume_mask: 0,
            uptime_seconds: 0,
            total_read_ops: 0,
            total_write_ops: 0,
            redirected_write_ops: 0,
            _reserved: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfStatusReply>() == 64);
const _: () = assert!(core::mem::align_of::<OuwfStatusReply>() == 8);

/// Real-time overlay capacity and utilization statistics (64-byte cache-line aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfOverlayStatsReply {
    pub magic: u32,
    pub overlay_type: u32,
    pub tier1_ram_used_bytes: u64,
    pub tier1_ram_max_bytes: u64,
    pub tier2_disk_used_bytes: u64,
    pub tier2_disk_max_bytes: u64,
    pub dirty_radix_nodes: u64,
    pub overflow_drop_count: u64,
    pub _reserved: u64, // Pads to exact 64-byte boundary
}

impl Default for OuwfOverlayStatsReply {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            overlay_type: 0,
            tier1_ram_used_bytes: 0,
            tier1_ram_max_bytes: 0,
            tier2_disk_used_bytes: 0,
            tier2_disk_max_bytes: 0,
            dirty_radix_nodes: 0,
            overflow_drop_count: 0,
            _reserved: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfOverlayStatsReply>() == 64);
const _: () = assert!(core::mem::align_of::<OuwfOverlayStatsReply>() == 8);

/// Request structure to modify next boot protection state.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfSetStateReq {
    pub magic: u32,
    pub enable_protection: u32,
    pub thaw_reboots_count: u32,
    pub immediate: u32,
}

impl Default for OuwfSetStateReq {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_protection: 0,
            thaw_reboots_count: 0,
            immediate: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfSetStateReq>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfSetStateReq>() == 4);

/// Configuration parameters for Tier 1 and Tier 2 storage.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfOverlayConfigReq {
    pub magic: u32,
    pub overlay_type: u32,
    pub tier1_max_bytes: u64,
    pub tier2_max_bytes: u64,
    pub warning_threshold_pct: u32,
    pub critical_reboot_pct: u32,
}

impl Default for OuwfOverlayConfigReq {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            overlay_type: 2, // Hybrid
            tier1_max_bytes: 1024 * 1024 * 1024,
            tier2_max_bytes: 20 * 1024 * 1024 * 1024,
            warning_threshold_pct: 80,
            critical_reboot_pct: 92,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfOverlayConfigReq>() == 32);
const _: () = assert!(core::mem::align_of::<OuwfOverlayConfigReq>() == 8);

/// Physical disk sector extent descriptor for pass-through exclusions or commits.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfExtentReq {
    pub magic: u32,
    pub volume_index: u32,
    pub starting_lba: u64,
    pub sector_count: u64,
    pub flags: u32,
    pub _padding: u32,
}

impl Default for OuwfExtentReq {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            volume_index: 0,
            starting_lba: 0,
            sector_count: 0,
            flags: 0,
            _padding: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfExtentReq>() == 32);
const _: () = assert!(core::mem::align_of::<OuwfExtentReq>() == 8);

/// Driver self-defense anti-tamper toggle request.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuwfAntiTamperReq {
    pub magic: u32,
    pub enable_anti_tamper: u32,
    pub protect_service_pid: u32,
    pub _padding: u32,
}

impl Default for OuwfAntiTamperReq {
    fn default() -> Self {
        Self {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_anti_tamper: 0,
            protect_service_pid: 0,
            _padding: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<OuwfAntiTamperReq>() == 16);
const _: () = assert!(core::mem::align_of::<OuwfAntiTamperReq>() == 4);
