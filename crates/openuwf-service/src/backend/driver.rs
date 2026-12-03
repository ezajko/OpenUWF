//! OpenUWF Ring 0 Driver WriteFilterBackend Adapter (Spec 12 / A-16a)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use openuwf_protocol::error::{ConfigError, ProtocolError};
use openuwf_protocol::ioctl::{
    OuwfAntiTamperReq, OuwfBasicReply, OuwfExtentReq, OuwfOverlayConfigReq, OuwfOverlayStatsReply,
    OuwfSetStateReq, OuwfStatusReply, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT, IOCTL_OUWF_COMMIT_EXTENTS,
    IOCTL_OUWF_GET_OVERLAY_STATS, IOCTL_OUWF_GET_STATUS, IOCTL_OUWF_SET_ANTITAMPER,
    IOCTL_OUWF_SET_NEXT_STATE, IOCTL_OUWF_SET_OVERLAY_CONFIG, OUWF_PROTOCOL_MAGIC,
    OUWF_PROTOCOL_VERSION,
};
use openuwf_protocol::{
    FilterStatusDto, OuwfError, OverlayConfig, OverlayTelemetryDto, ServiceConfig, VolumeStatusDto,
};
use openuwf_win32::{IoctlDeviceConfig, Win32DeviceHandle};

use super::WriteFilterBackend;
use crate::thaw_space::extract_drive_letter;

const NTSTATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const NTSTATUS_DISK_FULL: u32 = 0xC000_007F;
const EXTENT_FLAG_COMMIT_FILE: u32 = 0;
const EXTENT_FLAG_COMMIT_DELETION: u32 = 1;

/// Safe abstraction over OS device I/O control calls (`DeviceIoControl` on Windows).
pub trait DriverIoctlTransport: Send + Sync {
    fn transact_ioctl(
        &self,
        ioctl_code: u32,
        in_buffer: &[u8],
        out_capacity: usize,
    ) -> Result<Vec<u8>, OuwfError>;
}

/// Safe `DriverIoctlTransport` adapter delegating synchronous IOCTLs to `openuwf_win32::Win32DeviceHandle`.
pub struct Win32DriverIoctlTransport {
    config: IoctlDeviceConfig,
    handle: Mutex<Option<Win32DeviceHandle>>,
}

impl Win32DriverIoctlTransport {
    /// Creates a lazy-opening transport using validated `IoctlDeviceConfig` bounds.
    pub fn new(config: IoctlDeviceConfig) -> Result<Self, OuwfError> {
        config.validate()?;
        Ok(Self {
            config,
            handle: Mutex::new(None),
        })
    }

    /// Builds a validated transport bound to `ServiceConfig::driver_device_name` and `max_frame_size_bytes`.
    pub fn from_service_config(service: &ServiceConfig) -> Result<Self, OuwfError> {
        let defaults = IoctlDeviceConfig::default();
        let max_frame =
            usize::try_from(service.max_frame_size_bytes).unwrap_or(defaults.max_out_bytes);
        Self::new(IoctlDeviceConfig {
            device_path: service.driver_device_name.clone(),
            max_in_bytes: max_frame,
            max_out_bytes: max_frame,
        })
    }
}

impl DriverIoctlTransport for Win32DriverIoctlTransport {
    fn transact_ioctl(
        &self,
        ioctl_code: u32,
        in_buffer: &[u8],
        out_capacity: usize,
    ) -> Result<Vec<u8>, OuwfError> {
        if in_buffer.len() > self.config.max_in_bytes {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "IOCTL input buffer exceeds configured max_in_bytes",
            )));
        }
        if out_capacity == 0 || out_capacity > self.config.max_out_bytes {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "IOCTL output capacity must be within 1..=max_out_bytes",
            )));
        }
        let mut guard = self.handle.lock().map_err(|_| {
            OuwfError::IpcTransport(String::from("Win32DriverIoctlTransport lock poisoned"))
        })?;
        if guard.is_none() {
            *guard = Some(Win32DeviceHandle::open(&self.config)?);
        }
        match guard.as_ref() {
            Some(handle) => handle.transact_ioctl(ioctl_code, in_buffer, out_capacity),
            None => Err(OuwfError::IpcTransport(String::from(
                "Win32DeviceHandle was not initialized",
            ))),
        }
    }
}

/// Write filter backend communicating with `openuwf.sys` over `IOCTL_OUWF_*`.
pub struct OpenUwfDriverBackend {
    transport: Arc<dyn DriverIoctlTransport>,
    exclusions: RwLock<HashSet<String>>,
    configured_volumes: RwLock<u32>,
    passthrough_extents: RwLock<Vec<(char, u64, u64)>>,
    thresholds: RwLock<(u8, u8)>,
}

impl OpenUwfDriverBackend {
    pub fn new(transport: Arc<dyn DriverIoctlTransport>) -> Self {
        let defaults = OverlayConfig::default();
        Self {
            transport,
            exclusions: RwLock::new(HashSet::new()),
            configured_volumes: RwLock::new(0),
            passthrough_extents: RwLock::new(Vec::new()),
            thresholds: RwLock::new((
                defaults.warning_threshold_percent,
                defaults.critical_reboot_threshold_percent,
            )),
        }
    }

    pub fn with_thresholds(self, warning: u8, critical: u8) -> Result<Self, OuwfError> {
        Self::validate_thresholds(warning, critical)?;
        *Self::write_guard(&self.thresholds)? = (warning, critical);
        Ok(self)
    }

    /// Arms or disarms driver anti-tamper protection (`IOCTL_OUWF_SET_ANTITAMPER`).
    pub fn set_anti_tamper(&self, enable: bool, protect_service_pid: u32) -> Result<(), OuwfError> {
        let req = OuwfAntiTamperReq {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_anti_tamper: u32::from(enable),
            protect_service_pid,
            _padding: 0,
        };
        let in_buf = Self::encode_anti_tamper_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_SET_ANTITAMPER,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)
    }

    fn read_guard<'a, T>(lock: &'a RwLock<T>) -> Result<RwLockReadGuard<'a, T>, OuwfError> {
        lock.read()
            .map_err(|_| OuwfError::IpcTransport(String::from("Driver backend lock poisoned")))
    }

    fn write_guard<'a, T>(lock: &'a RwLock<T>) -> Result<RwLockWriteGuard<'a, T>, OuwfError> {
        lock.write()
            .map_err(|_| OuwfError::IpcTransport(String::from("Driver backend lock poisoned")))
    }

    fn validate_drive(drive_letter: char) -> Result<char, OuwfError> {
        let drive = drive_letter.to_ascii_uppercase();
        if drive.is_ascii_uppercase() {
            Ok(drive)
        } else {
            Err(OuwfError::InvalidVolume(drive_letter))
        }
    }

    fn validate_thresholds(warning: u8, critical: u8) -> Result<(), OuwfError> {
        if warning == 0 || critical > 100 || warning >= critical {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "overlay thresholds must satisfy 0 < warning < critical <= 100",
            )));
        }
        Ok(())
    }

    fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, OuwfError> {
        let bytes: [u8; 4] = buf
            .get(offset..offset + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                    "Truncated driver IOCTL reply",
                )))
            })?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, OuwfError> {
        let bytes: [u8; 8] = buf
            .get(offset..offset + 8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                    "Truncated driver IOCTL reply",
                )))
            })?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn decode_status_reply(buf: &[u8]) -> Result<OuwfStatusReply, OuwfError> {
        if buf.len() < core::mem::size_of::<OuwfStatusReply>() {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                format!(
                    "OuwfStatusReply too short: {} bytes (expected {})",
                    buf.len(),
                    core::mem::size_of::<OuwfStatusReply>()
                ),
            )));
        }
        let magic = Self::read_u32_le(buf, 0)?;
        if magic != OUWF_PROTOCOL_MAGIC {
            return Err(OuwfError::Protocol(ProtocolError::InvalidMagic));
        }
        let protocol_version = Self::read_u32_le(buf, 4)?;
        if protocol_version != OUWF_PROTOCOL_VERSION {
            return Err(OuwfError::Protocol(ProtocolError::UnsupportedVersion(
                protocol_version as u16,
            )));
        }
        Ok(OuwfStatusReply {
            magic,
            protocol_version,
            is_active: Self::read_u32_le(buf, 8)?,
            next_boot_active: Self::read_u32_le(buf, 12)?,
            thaw_reboots_remaining: Self::read_u32_le(buf, 16)?,
            protected_volume_mask: Self::read_u32_le(buf, 20)?,
            uptime_seconds: Self::read_u64_le(buf, 24)?,
            total_read_ops: Self::read_u64_le(buf, 32)?,
            total_write_ops: Self::read_u64_le(buf, 40)?,
            redirected_write_ops: Self::read_u64_le(buf, 48)?,
            _reserved: Self::read_u64_le(buf, 56)?,
        })
    }

    fn decode_overlay_reply(buf: &[u8]) -> Result<OuwfOverlayStatsReply, OuwfError> {
        if buf.len() < core::mem::size_of::<OuwfOverlayStatsReply>() {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                format!(
                    "OuwfOverlayStatsReply too short: {} bytes (expected {})",
                    buf.len(),
                    core::mem::size_of::<OuwfOverlayStatsReply>()
                ),
            )));
        }
        let magic = Self::read_u32_le(buf, 0)?;
        if magic != OUWF_PROTOCOL_MAGIC {
            return Err(OuwfError::Protocol(ProtocolError::InvalidMagic));
        }
        Ok(OuwfOverlayStatsReply {
            magic,
            overlay_type: Self::read_u32_le(buf, 4)?,
            tier1_ram_used_bytes: Self::read_u64_le(buf, 8)?,
            tier1_ram_max_bytes: Self::read_u64_le(buf, 16)?,
            tier2_disk_used_bytes: Self::read_u64_le(buf, 24)?,
            tier2_disk_max_bytes: Self::read_u64_le(buf, 32)?,
            dirty_radix_nodes: Self::read_u64_le(buf, 40)?,
            overflow_drop_count: Self::read_u64_le(buf, 48)?,
            _reserved: Self::read_u64_le(buf, 56)?,
        })
    }

    fn check_optional_basic_reply(buf: &[u8]) -> Result<(), OuwfError> {
        if buf.is_empty() {
            return Ok(());
        }
        if buf.len() < core::mem::size_of::<OuwfBasicReply>() {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                String::from("Truncated OuwfBasicReply buffer"),
            )));
        }
        let magic = Self::read_u32_le(buf, 0)?;
        if magic != OUWF_PROTOCOL_MAGIC {
            return Err(OuwfError::Protocol(ProtocolError::InvalidMagic));
        }
        let status_code = Self::read_u32_le(buf, 4)?;
        match status_code {
            0 => Ok(()),
            NTSTATUS_DISK_FULL => Err(OuwfError::OverlayExhausted),
            status => Err(OuwfError::IoctlFailed { status }),
        }
    }

    fn encode_set_state_req(req: &OuwfSetStateReq) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&req.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&req.enable_protection.to_le_bytes());
        buf[8..12].copy_from_slice(&req.thaw_reboots_count.to_le_bytes());
        buf[12..16].copy_from_slice(&req.immediate.to_le_bytes());
        buf
    }

    fn encode_overlay_config_req(req: &OuwfOverlayConfigReq) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&req.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&req.overlay_type.to_le_bytes());
        buf[8..16].copy_from_slice(&req.tier1_max_bytes.to_le_bytes());
        buf[16..24].copy_from_slice(&req.tier2_max_bytes.to_le_bytes());
        buf[24..28].copy_from_slice(&req.warning_threshold_pct.to_le_bytes());
        buf[28..32].copy_from_slice(&req.critical_reboot_pct.to_le_bytes());
        buf
    }

    fn encode_extent_req(req: &OuwfExtentReq) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&req.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&req.volume_index.to_le_bytes());
        buf[8..16].copy_from_slice(&req.starting_lba.to_le_bytes());
        buf[16..24].copy_from_slice(&req.sector_count.to_le_bytes());
        buf[24..28].copy_from_slice(&req.flags.to_le_bytes());
        buf[28..32].copy_from_slice(&req._padding.to_le_bytes());
        buf
    }

    fn encode_anti_tamper_req(req: &OuwfAntiTamperReq) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&req.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&req.enable_anti_tamper.to_le_bytes());
        buf[8..12].copy_from_slice(&req.protect_service_pid.to_le_bytes());
        buf[12..16].copy_from_slice(&req._padding.to_le_bytes());
        buf
    }

    fn count_exclusions_for_drive(exclusions: &HashSet<String>, drive: char) -> u32 {
        exclusions
            .iter()
            .filter(|path| extract_drive_letter(path) == Some(drive))
            .count() as u32
    }

    fn commit_path(&self, path: &str, flags: u32) -> Result<(), OuwfError> {
        if path.trim().is_empty() {
            return Err(OuwfError::IoctlFailed {
                status: NTSTATUS_INVALID_PARAMETER,
            });
        }
        let volume_index = extract_drive_letter(path)
            .map(|d| (d as u8 - b'A') as u32)
            .unwrap_or(0);
        let req = OuwfExtentReq {
            magic: OUWF_PROTOCOL_MAGIC,
            volume_index,
            starting_lba: 0,
            sector_count: 0,
            flags,
            _padding: 0,
        };
        let in_buf = Self::encode_extent_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_COMMIT_EXTENTS,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)
    }
}

impl WriteFilterBackend for OpenUwfDriverBackend {
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError> {
        let raw = self.transport.transact_ioctl(
            IOCTL_OUWF_GET_STATUS,
            &[],
            core::mem::size_of::<OuwfStatusReply>(),
        )?;
        let reply = Self::decode_status_reply(&raw)?;
        let extra_mask = *Self::read_guard(&self.configured_volumes)?;
        let exclusions = Self::read_guard(&self.exclusions)?;

        let effective_mask = reply.protected_volume_mask | extra_mask;
        let mut volumes = Vec::new();
        for idx in 0..26u8 {
            let bit = 1u32 << idx;
            if (effective_mask & bit) != 0 {
                let drive = (b'A' + idx) as char;
                volumes.push(VolumeStatusDto {
                    drive_letter: drive,
                    device_path: format!(r"\Device\HarddiskVolume{}", idx + 1),
                    is_protected: (reply.protected_volume_mask & bit) != 0,
                    active_exclusions_count: Self::count_exclusions_for_drive(&exclusions, drive),
                });
            }
        }

        Ok(FilterStatusDto {
            backend_type: String::from("OpenUwfDriver"),
            is_currently_protected: reply.is_active != 0,
            is_next_boot_protected: reply.next_boot_active != 0,
            thaw_reboots_remaining: reply.thaw_reboots_remaining,
            uptime_seconds: reply.uptime_seconds,
            volumes,
        })
    }

    fn set_protection(&self, enable: bool, immediate: bool) -> Result<(), OuwfError> {
        let req = OuwfSetStateReq {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_protection: u32::from(enable),
            thaw_reboots_count: 0,
            immediate: u32::from(immediate),
        };
        let in_buf = Self::encode_set_state_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_SET_NEXT_STATE,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)
    }

    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError> {
        let req = OuwfSetStateReq {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_protection: u32::from(count == 0),
            thaw_reboots_count: count,
            immediate: 0,
        };
        let in_buf = Self::encode_set_state_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_SET_NEXT_STATE,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)
    }

    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError> {
        let raw = self.transport.transact_ioctl(
            IOCTL_OUWF_GET_OVERLAY_STATS,
            &[],
            core::mem::size_of::<OuwfOverlayStatsReply>(),
        )?;
        let reply = Self::decode_overlay_reply(&raw)?;
        let (warn, crit) = *Self::read_guard(&self.thresholds)?;

        let total_used = reply
            .tier1_ram_used_bytes
            .saturating_add(reply.tier2_disk_used_bytes);
        let total_max = reply
            .tier1_ram_max_bytes
            .saturating_add(reply.tier2_disk_max_bytes);
        let usage_percentage = if total_max == 0 {
            0.0
        } else {
            ((total_used as f64 / total_max as f64) * 100.0).clamp(0.0, 100.0) as f32
        };

        Ok(OverlayTelemetryDto {
            overlay_type: reply.overlay_type,
            tier1_ram_used_bytes: reply.tier1_ram_used_bytes,
            tier1_ram_max_bytes: reply.tier1_ram_max_bytes,
            tier2_disk_used_bytes: reply.tier2_disk_used_bytes,
            tier2_disk_max_bytes: reply.tier2_disk_max_bytes,
            usage_percentage,
            warning_threshold_percent: warn,
            critical_threshold_percent: crit,
        })
    }

    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError> {
        let drive = Self::validate_drive(drive_letter)?;
        let bit = 1u32 << (drive as u8 - b'A');
        *Self::write_guard(&self.configured_volumes)? |= bit;
        Ok(())
    }

    fn unprotect_volume(&self, drive_letter: char) -> Result<(), OuwfError> {
        let drive = Self::validate_drive(drive_letter)?;
        let bit = 1u32 << (drive as u8 - b'A');
        *Self::write_guard(&self.configured_volumes)? &= !bit;
        Ok(())
    }

    fn commit_file(&self, path: &str) -> Result<(), OuwfError> {
        self.commit_path(path, EXTENT_FLAG_COMMIT_FILE)
    }

    fn commit_file_deletion(&self, path: &str) -> Result<(), OuwfError> {
        self.commit_path(path, EXTENT_FLAG_COMMIT_DELETION)
    }

    fn add_exclusion(&self, path: &str) -> Result<(), OuwfError> {
        if path.trim().is_empty() {
            return Err(OuwfError::IoctlFailed {
                status: NTSTATUS_INVALID_PARAMETER,
            });
        }
        Self::write_guard(&self.exclusions)?.insert(path.to_string());
        Ok(())
    }

    fn remove_exclusion(&self, path: &str) -> Result<(), OuwfError> {
        if path.trim().is_empty() {
            return Err(OuwfError::IoctlFailed {
                status: NTSTATUS_INVALID_PARAMETER,
            });
        }
        Self::write_guard(&self.exclusions)?.remove(path);
        Ok(())
    }

    fn get_exclusions(&self) -> Result<Vec<String>, OuwfError> {
        Ok(Self::read_guard(&self.exclusions)?
            .iter()
            .cloned()
            .collect())
    }

    fn set_overlay_thresholds(&self, warning: u8, critical: u8) -> Result<(), OuwfError> {
        Self::validate_thresholds(warning, critical)?;
        let defaults = OverlayConfig::default();
        let req = OuwfOverlayConfigReq {
            magic: OUWF_PROTOCOL_MAGIC,
            overlay_type: defaults.overlay_type,
            tier1_max_bytes: defaults.tier1_ram_cache_bytes,
            tier2_max_bytes: defaults.tier2_swap_file_bytes,
            warning_threshold_pct: u32::from(warning),
            critical_reboot_pct: u32::from(critical),
        };
        let in_buf = Self::encode_overlay_config_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_SET_OVERLAY_CONFIG,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)?;
        *Self::write_guard(&self.thresholds)? = (warning, critical);
        Ok(())
    }

    fn add_passthrough_extent(
        &self,
        drive_letter: char,
        starting_lba: u64,
        sector_count: u64,
    ) -> Result<(), OuwfError> {
        let drive = Self::validate_drive(drive_letter)?;
        if sector_count == 0 {
            return Err(OuwfError::IoctlFailed {
                status: NTSTATUS_INVALID_PARAMETER,
            });
        }
        let req = OuwfExtentReq {
            magic: OUWF_PROTOCOL_MAGIC,
            volume_index: (drive as u8 - b'A') as u32,
            starting_lba,
            sector_count,
            flags: 0,
            _padding: 0,
        };
        let in_buf = Self::encode_extent_req(&req);
        let out_buf = self.transport.transact_ioctl(
            IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
            &in_buf,
            core::mem::size_of::<OuwfBasicReply>(),
        )?;
        Self::check_optional_basic_reply(&out_buf)?;
        Self::write_guard(&self.passthrough_extents)?.push((drive, starting_lba, sector_count));
        Ok(())
    }

    fn get_passthrough_extents(&self) -> Vec<(char, u64, u64)> {
        self.passthrough_extents
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}
