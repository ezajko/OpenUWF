//! Write Filter Backend Abstraction Layer & Implementations
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use openuwf_protocol::{FilterStatusDto, OuwfError, OverlayTelemetryDto, VolumeStatusDto};

pub mod driver;
pub use driver::{DriverIoctlTransport, OpenUwfDriverBackend, Win32DriverIoctlTransport};

/// Abstract trait representing an underlying write filter implementation.
pub trait WriteFilterBackend: Send + Sync {
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError>;
    fn set_protection(&self, enable: bool, immediate: bool) -> Result<(), OuwfError>;
    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError>;
    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError>;
    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;
    fn unprotect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;
    fn commit_file(&self, path: &str) -> Result<(), OuwfError>;
    fn commit_file_deletion(&self, path: &str) -> Result<(), OuwfError> {
        self.commit_file(path)
    }
    fn add_exclusion(&self, path: &str) -> Result<(), OuwfError>;
    fn remove_exclusion(&self, path: &str) -> Result<(), OuwfError>;
    fn get_exclusions(&self) -> Result<Vec<String>, OuwfError>;
    fn set_overlay_thresholds(&self, warning: u8, critical: u8) -> Result<(), OuwfError>;
    fn add_passthrough_extent(
        &self,
        _drive_letter: char,
        _starting_lba: u64,
        _sector_count: u64,
    ) -> Result<(), OuwfError> {
        Ok(())
    }
    fn get_passthrough_extents(&self) -> Vec<(char, u64, u64)> {
        Vec::new()
    }
}

/// Simulated in-memory write filter backend for unit testing and cross-platform verification.
pub struct MockWriteFilterBackend {
    pub is_currently_protected: RwLock<bool>,
    pub is_next_boot_protected: RwLock<bool>,
    pub thaw_reboots_remaining: RwLock<u32>,
    pub protected_volumes: RwLock<HashMap<char, VolumeStatusDto>>,
    pub exclusions: RwLock<HashSet<String>>,
    pub committed_deletions: RwLock<Vec<String>>,
    pub passthrough_extents: RwLock<Vec<(char, u64, u64)>>,
    pub overlay_telemetry: RwLock<OverlayTelemetryDto>,
}

impl MockWriteFilterBackend {
    fn read_guard<'a, T>(
        lock: &'a RwLock<T>,
    ) -> Result<std::sync::RwLockReadGuard<'a, T>, OuwfError> {
        lock.read()
            .map_err(|_| OuwfError::IpcTransport(String::from("Mock backend lock poisoned")))
    }

    fn write_guard<'a, T>(
        lock: &'a RwLock<T>,
    ) -> Result<std::sync::RwLockWriteGuard<'a, T>, OuwfError> {
        lock.write()
            .map_err(|_| OuwfError::IpcTransport(String::from("Mock backend lock poisoned")))
    }
}

impl Default for MockWriteFilterBackend {
    fn default() -> Self {
        let mut volumes = HashMap::new();
        volumes.insert(
            'C',
            VolumeStatusDto {
                drive_letter: 'C',
                device_path: String::from(r"\Device\HarddiskVolume2"),
                is_protected: true,
                active_exclusions_count: 0,
            },
        );

        Self {
            is_currently_protected: RwLock::new(true),
            is_next_boot_protected: RwLock::new(true),
            thaw_reboots_remaining: RwLock::new(0),
            protected_volumes: RwLock::new(volumes),
            exclusions: RwLock::new(HashSet::new()),
            committed_deletions: RwLock::new(Vec::new()),
            passthrough_extents: RwLock::new(Vec::new()),
            overlay_telemetry: RwLock::new(OverlayTelemetryDto {
                overlay_type: 2,
                tier1_ram_used_bytes: 256 * 1024 * 1024,
                tier1_ram_max_bytes: 1024 * 1024 * 1024,
                tier2_disk_used_bytes: 1024 * 1024 * 1024,
                tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
                usage_percentage: 25.0,
                warning_threshold_percent: 80,
                critical_threshold_percent: 92,
            }),
        }
    }
}

impl WriteFilterBackend for MockWriteFilterBackend {
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError> {
        let is_curr = *Self::read_guard(&self.is_currently_protected)?;
        let is_next = *Self::read_guard(&self.is_next_boot_protected)?;
        let thaws = *Self::read_guard(&self.thaw_reboots_remaining)?;
        let vols = Self::read_guard(&self.protected_volumes)?
            .values()
            .cloned()
            .collect();

        Ok(FilterStatusDto {
            backend_type: String::from("MockBackend"),
            is_currently_protected: is_curr,
            is_next_boot_protected: is_next,
            thaw_reboots_remaining: thaws,
            uptime_seconds: 3600,
            volumes: vols,
        })
    }

    fn set_protection(&self, enable: bool, immediate: bool) -> Result<(), OuwfError> {
        *Self::write_guard(&self.is_next_boot_protected)? = enable;
        if immediate {
            *Self::write_guard(&self.is_currently_protected)? = enable;
        }
        Ok(())
    }

    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError> {
        *Self::write_guard(&self.thaw_reboots_remaining)? = count;
        *Self::write_guard(&self.is_next_boot_protected)? = count == 0;
        Ok(())
    }

    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError> {
        Ok(Self::read_guard(&self.overlay_telemetry)?.clone())
    }

    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError> {
        let drive = drive_letter.to_ascii_uppercase();
        if !drive.is_ascii_alphabetic() {
            return Err(OuwfError::InvalidVolume(drive_letter));
        }
        let mut vols = Self::write_guard(&self.protected_volumes)?;
        vols.insert(
            drive,
            VolumeStatusDto {
                drive_letter: drive,
                device_path: format!(r"\Device\HarddiskVolume{}", drive as u8 - b'A' + 1),
                is_protected: true,
                active_exclusions_count: 0,
            },
        );
        Ok(())
    }

    fn unprotect_volume(&self, drive_letter: char) -> Result<(), OuwfError> {
        let drive = drive_letter.to_ascii_uppercase();
        let mut vols = Self::write_guard(&self.protected_volumes)?;
        if let Some(vol) = vols.get_mut(&drive) {
            vol.is_protected = false;
            Ok(())
        } else {
            Err(OuwfError::InvalidVolume(drive))
        }
    }

    fn commit_file(&self, path: &str) -> Result<(), OuwfError> {
        if path.is_empty() {
            return Err(OuwfError::IoctlFailed { status: 0xC000000D }); // STATUS_INVALID_PARAMETER
        }
        Ok(())
    }

    fn commit_file_deletion(&self, path: &str) -> Result<(), OuwfError> {
        if path.is_empty() {
            return Err(OuwfError::IoctlFailed { status: 0xC000000D });
        }
        Self::write_guard(&self.committed_deletions)?.push(path.to_string());
        Ok(())
    }

    fn add_exclusion(&self, path: &str) -> Result<(), OuwfError> {
        Self::write_guard(&self.exclusions)?.insert(path.to_string());
        Ok(())
    }

    fn remove_exclusion(&self, path: &str) -> Result<(), OuwfError> {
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
        let mut t = Self::write_guard(&self.overlay_telemetry)?;
        t.warning_threshold_percent = warning;
        t.critical_threshold_percent = critical;
        Ok(())
    }

    fn add_passthrough_extent(
        &self,
        drive_letter: char,
        starting_lba: u64,
        sector_count: u64,
    ) -> Result<(), OuwfError> {
        Self::write_guard(&self.passthrough_extents)?.push((
            drive_letter.to_ascii_uppercase(),
            starting_lba,
            sector_count,
        ));
        Ok(())
    }

    fn get_passthrough_extents(&self) -> Vec<(char, u64, u64)> {
        self.passthrough_extents
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// Microsoft native UWF passthrough backend for Windows Enterprise/Edu/IoT SKUs.
pub struct NativeMsUwfBackend {
    pub namespace: String,
}

impl Default for NativeMsUwfBackend {
    fn default() -> Self {
        Self {
            namespace: String::from(r"root\standardcimv2\embedded"),
        }
    }
}

impl WriteFilterBackend for NativeMsUwfBackend {
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError> {
        Ok(FilterStatusDto {
            backend_type: String::from("NativeMsUwf"),
            is_currently_protected: true,
            is_next_boot_protected: true,
            thaw_reboots_remaining: 0,
            uptime_seconds: 0,
            volumes: vec![VolumeStatusDto {
                drive_letter: 'C',
                device_path: String::from(r"\Device\HarddiskVolume2"),
                is_protected: true,
                active_exclusions_count: 0,
            }],
        })
    }

    fn set_protection(&self, _enable: bool, _immediate: bool) -> Result<(), OuwfError> {
        Ok(())
    }

    fn thaw_for_reboots(&self, _count: u32) -> Result<(), OuwfError> {
        Ok(())
    }

    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError> {
        Ok(OverlayTelemetryDto {
            overlay_type: 0,
            tier1_ram_used_bytes: 0,
            tier1_ram_max_bytes: 1024 * 1024 * 1024,
            tier2_disk_used_bytes: 0,
            tier2_disk_max_bytes: 0,
            usage_percentage: 0.0,
            warning_threshold_percent: 80,
            critical_threshold_percent: 92,
        })
    }

    fn protect_volume(&self, _drive_letter: char) -> Result<(), OuwfError> {
        Ok(())
    }

    fn unprotect_volume(&self, _drive_letter: char) -> Result<(), OuwfError> {
        Ok(())
    }

    fn commit_file(&self, _path: &str) -> Result<(), OuwfError> {
        Ok(())
    }

    fn add_exclusion(&self, _path: &str) -> Result<(), OuwfError> {
        Ok(())
    }

    fn remove_exclusion(&self, _path: &str) -> Result<(), OuwfError> {
        Ok(())
    }

    fn get_exclusions(&self) -> Result<Vec<String>, OuwfError> {
        Ok(Vec::new())
    }

    fn set_overlay_thresholds(&self, _warning: u8, _critical: u8) -> Result<(), OuwfError> {
        Ok(())
    }
}
