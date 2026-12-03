//! ThawSpace Fixed-VHDX Persistent Storage Manager (Spec 11 / DeepFreeze Mode)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::RwLock;

use openuwf_protocol::{OuwfError, ThawSpaceConfig};

/// Physical disk sector extent backing a Fixed `.vhdx` ThawSpace container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThawSpaceExtent {
    pub starting_lba: u64,
    pub sector_count: u64,
}

/// Lifecycle state of a `ThawSpace` persistent virtual volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThawSpaceState {
    Disabled,
    Unprovisioned,
    Detached {
        vhdx_path: String,
        size_mb: u64,
    },
    Attached {
        drive_letter: char,
        vhdx_path: String,
        size_mb: u64,
        extents: Vec<ThawSpaceExtent>,
    },
}

/// Abstraction over Windows `VirtDisk.dll` (`vhdmp.sys`) + `FSCTL_GET_RETRIEVAL_POINTERS`.
pub trait ThawSpaceManager: Send + Sync {
    fn provision(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError>;
    fn attach(&self, cfg: &ThawSpaceConfig) -> Result<Vec<ThawSpaceExtent>, OuwfError>;
    fn detach(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError>;
    fn status(&self, cfg: &ThawSpaceConfig) -> Result<ThawSpaceState, OuwfError>;
}

/// Stateful in-memory `ThawSpaceManager` for Linux simulation and E2E testing.
pub struct MockThawSpaceManager {
    state: RwLock<ThawSpaceState>,
}

impl Default for MockThawSpaceManager {
    fn default() -> Self {
        Self {
            state: RwLock::new(ThawSpaceState::Unprovisioned),
        }
    }
}

impl ThawSpaceManager for MockThawSpaceManager {
    fn provision(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(());
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        if matches!(
            *guard,
            ThawSpaceState::Unprovisioned | ThawSpaceState::Disabled
        ) {
            *guard = ThawSpaceState::Detached {
                vhdx_path: cfg.vhdx_path.clone(),
                size_mb: cfg.size_mb,
            };
        }
        Ok(())
    }

    fn attach(&self, cfg: &ThawSpaceConfig) -> Result<Vec<ThawSpaceExtent>, OuwfError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(Vec::new());
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        if matches!(
            *guard,
            ThawSpaceState::Unprovisioned | ThawSpaceState::Disabled
        ) {
            return Err(OuwfError::IoctlFailed { status: 0xC00000BB });
        }
        let sectors = cfg.size_mb.saturating_mul(2048);
        let extents = vec![ThawSpaceExtent {
            starting_lba: 100_000,
            sector_count: sectors.max(1),
        }];
        *guard = ThawSpaceState::Attached {
            drive_letter: cfg.drive_letter,
            vhdx_path: cfg.vhdx_path.clone(),
            size_mb: cfg.size_mb,
            extents: extents.clone(),
        };
        Ok(extents)
    }

    fn detach(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        if let ThawSpaceState::Attached {
            vhdx_path, size_mb, ..
        } = &*guard
        {
            *guard = ThawSpaceState::Detached {
                vhdx_path: vhdx_path.clone(),
                size_mb: *size_mb,
            };
        } else if !cfg.enabled {
            *guard = ThawSpaceState::Disabled;
        }
        Ok(())
    }

    fn status(&self, cfg: &ThawSpaceConfig) -> Result<ThawSpaceState, OuwfError> {
        if !cfg.enabled {
            return Ok(ThawSpaceState::Disabled);
        }
        let guard = self
            .state
            .read()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        Ok(guard.clone())
    }
}

/// Windows `VirtDisk.dll` (`vhdmp.sys`) implementation shell (completed in R-03 on Windows).
#[derive(Default)]
pub struct Win32ThawSpaceManager;

impl Win32ThawSpaceManager {
    /// Queries physical disk LBA extents for a host backing file via `FSCTL_GET_RETRIEVAL_POINTERS`.
    pub fn query_file_lba_extents(
        file_path: &str,
        cfg: &openuwf_win32::RetrievalPointersConfig,
    ) -> Result<Vec<ThawSpaceExtent>, OuwfError> {
        let extents = openuwf_win32::FsctlRetrievalPointers::query_lba_extents(file_path, cfg)?;
        Ok(extents
            .into_iter()
            .map(|ext| ThawSpaceExtent {
                starting_lba: ext.starting_lba,
                sector_count: ext.sector_count,
            })
            .collect())
    }
}

impl ThawSpaceManager for Win32ThawSpaceManager {
    fn provision(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(());
        }
        let vcfg = openuwf_win32::VirtualDiskConfig::from_thaw_space(cfg)?;
        #[cfg(windows)]
        {
            if let Some(parent) = std::path::Path::new(&vcfg.vhdx_path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        OuwfError::IpcTransport(format!(
                            "Failed creating ThawSpace directory '{}': {e}",
                            parent.display()
                        ))
                    })?;
                }
            }
            if std::path::Path::new(&vcfg.vhdx_path).exists() {
                let _ = openuwf_win32::VirtualDiskHandle::open(&vcfg)?;
                return Ok(());
            }
            match openuwf_win32::VirtualDiskHandle::create_fixed(&vcfg) {
                Ok(_) => Ok(()),
                Err(OuwfError::IoctlFailed {
                    status: 0xC000_0035,
                }) => {
                    let _ = openuwf_win32::VirtualDiskHandle::open(&vcfg)?;
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = openuwf_win32::VirtualDiskHandle::create_fixed(&vcfg)?;
            Ok(())
        }
    }

    fn attach(&self, cfg: &ThawSpaceConfig) -> Result<Vec<ThawSpaceExtent>, OuwfError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(Vec::new());
        }
        let vcfg = openuwf_win32::VirtualDiskConfig::from_thaw_space(cfg)?;
        let handle = openuwf_win32::VirtualDiskHandle::open(&vcfg)?;
        handle.attach(&vcfg)?;
        Self::query_file_lba_extents(
            &vcfg.vhdx_path,
            &openuwf_win32::RetrievalPointersConfig::default(),
        )
    }

    fn detach(&self, cfg: &ThawSpaceConfig) -> Result<(), OuwfError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(());
        }
        let vcfg = openuwf_win32::VirtualDiskConfig::from_thaw_space(cfg)?;
        let handle = openuwf_win32::VirtualDiskHandle::open(&vcfg)?;
        handle.detach()
    }

    fn status(&self, cfg: &ThawSpaceConfig) -> Result<ThawSpaceState, OuwfError> {
        if !cfg.enabled {
            return Ok(ThawSpaceState::Disabled);
        }
        let vcfg = openuwf_win32::VirtualDiskConfig::from_thaw_space(cfg)?;
        if !std::path::Path::new(&vcfg.vhdx_path).exists() {
            return Ok(ThawSpaceState::Unprovisioned);
        }
        #[cfg(windows)]
        if let Ok(handle) = openuwf_win32::VirtualDiskHandle::open(&vcfg) {
            if handle.physical_path(vcfg.max_physical_path_chars).is_ok() {
                let extents = Self::query_file_lba_extents(
                    &vcfg.vhdx_path,
                    &openuwf_win32::RetrievalPointersConfig::default(),
                )
                .unwrap_or_default();
                return Ok(ThawSpaceState::Attached {
                    drive_letter: cfg.drive_letter,
                    vhdx_path: vcfg.vhdx_path,
                    size_mb: vcfg.size_mb,
                    extents,
                });
            }
        }
        Ok(ThawSpaceState::Detached {
            vhdx_path: vcfg.vhdx_path,
            size_mb: vcfg.size_mb,
        })
    }
}

/// Extracts the uppercase ASCII drive letter from a Windows path (e.g. `C:\...` -> `Some('C')`).
pub fn extract_drive_letter(path: &str) -> Option<char> {
    let bytes = path.trim().as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}
