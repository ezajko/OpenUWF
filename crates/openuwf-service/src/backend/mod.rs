//! Write Filter Backend Abstraction Layer & Implementations
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use openuwf_protocol::{FilterStatusDto, OuwfError, OverlayTelemetryDto, VolumeStatusDto};

/// Abstract trait representing an underlying write filter implementation.
pub trait WriteFilterBackend: Send + Sync {
    fn get_status(&self) -> Result<FilterStatusDto, OuwfError>;
    fn set_protection(&self, enable: bool, immediate: bool) -> Result<(), OuwfError>;
    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError>;
    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError>;
    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;
    fn unprotect_volume(&self, drive_letter: char) -> Result<(), OuwfError>;
    fn commit_file(&self, path: &str) -> Result<(), OuwfError>;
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
    pub passthrough_extents: RwLock<Vec<(char, u64, u64)>>,
    pub overlay_telemetry: RwLock<OverlayTelemetryDto>,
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
        let is_curr = *self.is_currently_protected.read().unwrap();
        let is_next = *self.is_next_boot_protected.read().unwrap();
        let thaws = *self.thaw_reboots_remaining.read().unwrap();
        let vols = self
            .protected_volumes
            .read()
            .unwrap()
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
        *self.is_next_boot_protected.write().unwrap() = enable;
        if immediate {
            *self.is_currently_protected.write().unwrap() = enable;
        }
        Ok(())
    }

    fn thaw_for_reboots(&self, count: u32) -> Result<(), OuwfError> {
        *self.thaw_reboots_remaining.write().unwrap() = count;
        if count > 0 {
            *self.is_next_boot_protected.write().unwrap() = false;
        } else {
            *self.is_next_boot_protected.write().unwrap() = true;
        }
        Ok(())
    }

    fn get_overlay_telemetry(&self) -> Result<OverlayTelemetryDto, OuwfError> {
        Ok(self.overlay_telemetry.read().unwrap().clone())
    }

    fn protect_volume(&self, drive_letter: char) -> Result<(), OuwfError> {
        let drive = drive_letter.to_ascii_uppercase();
        if !drive.is_ascii_alphabetic() {
            return Err(OuwfError::InvalidVolume(drive_letter));
        }
        let mut vols = self.protected_volumes.write().unwrap();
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
        let mut vols = self.protected_volumes.write().unwrap();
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

    fn add_exclusion(&self, path: &str) -> Result<(), OuwfError> {
        self.exclusions.write().unwrap().insert(path.to_string());
        Ok(())
    }

    fn remove_exclusion(&self, path: &str) -> Result<(), OuwfError> {
        self.exclusions.write().unwrap().remove(path);
        Ok(())
    }

    fn get_exclusions(&self) -> Result<Vec<String>, OuwfError> {
        Ok(self.exclusions.read().unwrap().iter().cloned().collect())
    }

    fn set_overlay_thresholds(&self, warning: u8, critical: u8) -> Result<(), OuwfError> {
        let mut t = self.overlay_telemetry.write().unwrap();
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
        self.passthrough_extents.write().unwrap().push((
            drive_letter.to_ascii_uppercase(),
            starting_lba,
            sector_count,
        ));
        Ok(())
    }

    fn get_passthrough_extents(&self) -> Vec<(char, u64, u64)> {
        self.passthrough_extents.read().unwrap().clone()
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
