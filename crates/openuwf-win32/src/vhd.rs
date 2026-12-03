//! Win32 `VirtDisk.dll` (`vhdmp.sys`) Fixed-VHDX Virtual Storage Shims
//!
//! Creates, opens, attaches, detaches, and queries Fixed `.vhdx` containers backing
//! OpenUWF DeepFreeze `ThawSpace` volumes without touching protected NTFS clusters dynamically.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{
    expand_system_path, ConfigError, OuwfError, ProtocolError, ThawSpaceConfig,
};

use crate::encode_utf16_null_terminated;
#[cfg(not(windows))]
use crate::STATUS_NOT_SUPPORTED;

/// Canonical Fixed `.vhdx` logical sector size (bytes).
pub const DEFAULT_VHD_SECTOR_SIZE_BYTES: u32 = 512;
/// `CREATE_VIRTUAL_DISK_PARAMETERS_DEFAULT_BLOCK_SIZE`.
pub const DEFAULT_VHD_BLOCK_SIZE_BYTES: u32 = 0;
/// Minimum allowed ThawSpace VHDX container size (MiB).
pub const DEFAULT_VHD_MIN_SIZE_MB: u64 = 64;
/// Upper size validation cap preventing byte-multiplication overflow (16 TiB).
pub const DEFAULT_VHD_MAX_SIZE_MB: u64 = 16 * 1024 * 1024;
/// Default wide-character buffer length allocated for `GetVirtualDiskPhysicalPath`.
pub const DEFAULT_VHD_PHYSICAL_PATH_CHARS: usize = 512;
/// Bytes per mebibyte.
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Validated configuration for Fixed `.vhdx` `VirtDisk.dll` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDiskConfig {
    pub vhdx_path: String,
    pub size_mb: u64,
    pub block_size_bytes: u32,
    pub sector_size_bytes: u32,
    pub full_physical_allocation: bool,
    pub permanent_lifetime: bool,
    pub rw_depth: u32,
    pub max_physical_path_chars: usize,
}

impl Default for VirtualDiskConfig {
    fn default() -> Self {
        let defaults = ThawSpaceConfig::default();
        Self {
            vhdx_path: defaults.vhdx_path,
            size_mb: defaults.size_mb,
            block_size_bytes: DEFAULT_VHD_BLOCK_SIZE_BYTES,
            sector_size_bytes: DEFAULT_VHD_SECTOR_SIZE_BYTES,
            full_physical_allocation: true,
            permanent_lifetime: true,
            rw_depth: 1,
            max_physical_path_chars: DEFAULT_VHD_PHYSICAL_PATH_CHARS,
        }
    }
}

impl VirtualDiskConfig {
    /// Builds and validates a `VirtualDiskConfig` from a `ThawSpaceConfig`, expanding environment variables.
    pub fn from_thaw_space(cfg: &ThawSpaceConfig) -> Result<Self, OuwfError> {
        cfg.validate()?;
        let out = Self {
            vhdx_path: expand_system_path(&cfg.vhdx_path),
            size_mb: cfg.size_mb,
            ..Self::default()
        };
        out.validate()?;
        Ok(out)
    }

    /// Validates `.vhdx` path, capacity bounds, sector size, open depth, and path buffer limits.
    pub fn validate(&self) -> Result<(), OuwfError> {
        let trimmed = self.vhdx_path.trim();
        if trimmed.is_empty() {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig vhdx_path must not be empty",
            )));
        }
        if trimmed.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig vhdx_path must not contain interior NUL characters",
            )));
        }
        if !trimmed.to_ascii_lowercase().ends_with(".vhdx") {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig vhdx_path must use a .vhdx extension",
            )));
        }
        if self.size_mb < DEFAULT_VHD_MIN_SIZE_MB || self.size_mb > DEFAULT_VHD_MAX_SIZE_MB {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig size_mb must fall within 64 MiB..=16 TiB",
            )));
        }
        if !matches!(self.sector_size_bytes, 0 | 512 | 4096) {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig sector_size_bytes must be 0, 512, or 4096",
            )));
        }
        if self.rw_depth == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig rw_depth must be non-zero",
            )));
        }
        if self.max_physical_path_chars < 16 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig max_physical_path_chars must be at least 16",
            )));
        }
        Ok(())
    }

    /// Computes exact container size in bytes with overflow protection.
    pub fn maximum_size_bytes(&self) -> Result<u64, OuwfError> {
        self.size_mb
            .checked_mul(BYTES_PER_MIB)
            .ok_or(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig byte size calculation overflowed",
            )))
    }
}

/// Decodes a Win32 NUL-terminated UTF-16 output path buffer into a validated Rust `String`.
pub fn parse_utf16_path_buffer(units: &[u16], byte_len: usize) -> Result<String, OuwfError> {
    if !byte_len.is_multiple_of(2) {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            String::from("Win32 UTF-16 path buffer reported odd byte count"),
        )));
    }
    let max_bytes = units.len().saturating_mul(2);
    if byte_len > max_bytes {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            String::from("Win32 UTF-16 path byte_len exceeds buffer capacity"),
        )));
    }
    let used_units = byte_len / 2;
    let slice = &units[..used_units];
    let nul_trimmed = match slice.iter().position(|&ch| ch == 0) {
        Some(pos) => &slice[..pos],
        None => slice,
    };
    if nul_trimmed.is_empty() {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            String::from("Win32 UTF-16 path buffer resolved to an empty path"),
        )));
    }
    String::from_utf16(nul_trimmed).map_err(|_| {
        OuwfError::Protocol(ProtocolError::Deserialization(String::from(
            "Win32 UTF-16 path buffer contains invalid UTF-16 code units",
        )))
    })
}

/// Thread-safe RAII handle over a `VirtDisk.dll` virtual disk session (`CloseHandle` on `Drop`).
#[derive(Debug)]
pub struct VirtualDiskHandle {
    #[cfg(windows)]
    handle: std::sync::Mutex<crate::handle::OwnedHandle>,
    #[cfg(not(windows))]
    #[allow(dead_code)]
    _unconstructible: (),
}

impl VirtualDiskHandle {
    /// Creates a Fixed `.vhdx` container via `CreateVirtualDisk`.
    pub fn create_fixed(cfg: &VirtualDiskConfig) -> Result<Self, OuwfError> {
        cfg.validate()?;
        let max_bytes = cfg.maximum_size_bytes()?;
        let path_wide = encode_utf16_null_terminated(cfg.vhdx_path.trim())?;

        #[cfg(windows)]
        {
            let owned = create_virtual_disk_win32(&path_wide, max_bytes, cfg)?;
            Ok(Self {
                handle: std::sync::Mutex::new(owned),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (max_bytes, path_wide);
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Opens an existing `.vhdx` container via `OpenVirtualDisk`.
    pub fn open(cfg: &VirtualDiskConfig) -> Result<Self, OuwfError> {
        cfg.validate()?;
        let path_wide = encode_utf16_null_terminated(cfg.vhdx_path.trim())?;

        #[cfg(windows)]
        {
            let owned = open_virtual_disk_win32(&path_wide, cfg)?;
            Ok(Self {
                handle: std::sync::Mutex::new(owned),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = path_wide;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Attaches (mounts) this opened `.vhdx` container via `AttachVirtualDisk`.
    pub fn attach(&self, cfg: &VirtualDiskConfig) -> Result<(), OuwfError> {
        cfg.validate()?;
        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("VirtualDiskHandle lock poisoned"))
            })?;
            attach_virtual_disk_win32(&guard, cfg)
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Detaches (dismounts) this opened `.vhdx` container via `DetachVirtualDisk`.
    pub fn detach(&self) -> Result<(), OuwfError> {
        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("VirtualDiskHandle lock poisoned"))
            })?;
            detach_virtual_disk_win32(&guard)
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Resolves the mounted physical drive path (e.g. `\\.\PhysicalDriveN`) via `GetVirtualDiskPhysicalPath`.
    pub fn physical_path(&self, max_chars: usize) -> Result<String, OuwfError> {
        if max_chars < 16 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskHandle physical_path buffer must allow at least 16 UTF-16 code units",
            )));
        }
        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("VirtualDiskHandle lock poisoned"))
            })?;
            physical_path_win32(&guard, max_chars)
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
mod win32_impl {
    use core::ptr::{null, null_mut};

    use openuwf_protocol::{ConfigError, OuwfError};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::Vhd::{
        AttachVirtualDisk, CreateVirtualDisk, DetachVirtualDisk, GetVirtualDiskPhysicalPath,
        OpenVirtualDisk, ATTACH_VIRTUAL_DISK_FLAG_NONE,
        ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME, ATTACH_VIRTUAL_DISK_PARAMETERS,
        ATTACH_VIRTUAL_DISK_PARAMETERS_0, ATTACH_VIRTUAL_DISK_PARAMETERS_0_0,
        ATTACH_VIRTUAL_DISK_VERSION_1, CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION,
        CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS,
        CREATE_VIRTUAL_DISK_PARAMETERS_0, CREATE_VIRTUAL_DISK_PARAMETERS_0_0,
        CREATE_VIRTUAL_DISK_VERSION_1, DETACH_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_FLAG_NONE,
        OPEN_VIRTUAL_DISK_PARAMETERS, OPEN_VIRTUAL_DISK_PARAMETERS_0,
        OPEN_VIRTUAL_DISK_PARAMETERS_0_0, OPEN_VIRTUAL_DISK_VERSION_1, VIRTUAL_DISK_ACCESS_ALL,
        VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    use super::{parse_utf16_path_buffer, VirtualDiskConfig};
    use crate::handle::OwnedHandle;
    use crate::win32_error_to_ouwf;

    fn vhdx_storage_type() -> VIRTUAL_STORAGE_TYPE {
        VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn create_virtual_disk_win32(
        path_wide: &[u16],
        max_bytes: u64,
        cfg: &VirtualDiskConfig,
    ) -> Result<OwnedHandle, OuwfError> {
        let storage_type = vhdx_storage_type();
        let params = CREATE_VIRTUAL_DISK_PARAMETERS {
            Version: CREATE_VIRTUAL_DISK_VERSION_1,
            Anonymous: CREATE_VIRTUAL_DISK_PARAMETERS_0 {
                Version1: CREATE_VIRTUAL_DISK_PARAMETERS_0_0 {
                    MaximumSize: max_bytes,
                    BlockSizeInBytes: cfg.block_size_bytes,
                    SectorSizeInBytes: cfg.sector_size_bytes,
                    ..Default::default()
                },
            },
        };
        let flags = if cfg.full_physical_allocation {
            CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION
        } else {
            CREATE_VIRTUAL_DISK_FLAG_NONE
        };
        let mut raw_handle: HANDLE = null_mut();

        // SAFETY:
        // 1. Invariants: `storage_type` and `params` match `CREATE_VIRTUAL_DISK_VERSION_1` ABI; `path_wide` is NUL-terminated.
        // 2. Thread/Token Cleanup: Newly allocated handle is wrapped immediately in `OwnedHandle` (`CloseHandle` on Drop).
        // 3. Bounds: Output `&mut raw_handle` receives one HANDLE pointer; optional SD/Parent/Source/Overlapped pointers are NULL.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` return immediately maps cleanly into `OuwfError::IoctlFailed`.
        let status = unsafe {
            CreateVirtualDisk(
                &storage_type,
                path_wide.as_ptr(),
                VIRTUAL_DISK_ACCESS_ALL,
                null_mut(),
                flags,
                0,
                &params,
                null(),
                &mut raw_handle,
            )
        };
        if status != 0 {
            return Err(win32_error_to_ouwf(status));
        }
        OwnedHandle::from_raw(raw_handle).map_err(win32_error_to_ouwf)
    }

    #[allow(unsafe_code)]
    pub(super) fn open_virtual_disk_win32(
        path_wide: &[u16],
        cfg: &VirtualDiskConfig,
    ) -> Result<OwnedHandle, OuwfError> {
        let storage_type = vhdx_storage_type();
        let params = OPEN_VIRTUAL_DISK_PARAMETERS {
            Version: OPEN_VIRTUAL_DISK_VERSION_1,
            Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
                Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 {
                    RWDepth: cfg.rw_depth,
                },
            },
        };
        let mut raw_handle: HANDLE = null_mut();

        // SAFETY:
        // 1. Invariants: `storage_type` and `params` match `OPEN_VIRTUAL_DISK_VERSION_1`; `path_wide` ends with 0u16.
        // 2. Thread/Token Cleanup: Returned handle wraps into RAII `OwnedHandle` for unconditional `CloseHandle`.
        // 3. Bounds: Writes one HANDLE into `&mut raw_handle`.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` return immediately converts into `OuwfError::IoctlFailed`.
        let status = unsafe {
            OpenVirtualDisk(
                &storage_type,
                path_wide.as_ptr(),
                VIRTUAL_DISK_ACCESS_ALL,
                OPEN_VIRTUAL_DISK_FLAG_NONE,
                &params,
                &mut raw_handle,
            )
        };
        if status != 0 {
            return Err(win32_error_to_ouwf(status));
        }
        OwnedHandle::from_raw(raw_handle).map_err(win32_error_to_ouwf)
    }

    #[allow(unsafe_code)]
    pub(super) fn attach_virtual_disk_win32(
        handle: &OwnedHandle,
        cfg: &VirtualDiskConfig,
    ) -> Result<(), OuwfError> {
        let params = ATTACH_VIRTUAL_DISK_PARAMETERS {
            Version: ATTACH_VIRTUAL_DISK_VERSION_1,
            Anonymous: ATTACH_VIRTUAL_DISK_PARAMETERS_0 {
                Version1: ATTACH_VIRTUAL_DISK_PARAMETERS_0_0 { Reserved: 0 },
            },
        };
        let flags = if cfg.permanent_lifetime {
            ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME
        } else {
            ATTACH_VIRTUAL_DISK_FLAG_NONE
        };

        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is a live virtual disk HANDLE; `params` matches `ATTACH_VIRTUAL_DISK_VERSION_1`.
        // 2. Thread/Token Cleanup: Synchronous overlapped=NULL call; caller retains `OwnedHandle` guard.
        // 3. Bounds: SecurityDescriptor and Overlapped pointers are NULL; scalar flags only.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` return immediately converts into `OuwfError::IoctlFailed`.
        let status =
            unsafe { AttachVirtualDisk(handle.as_raw(), null_mut(), flags, 0, &params, null()) };
        if status != 0 {
            Err(win32_error_to_ouwf(status))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn detach_virtual_disk_win32(handle: &OwnedHandle) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an open virtual disk HANDLE.
        // 2. Thread/Token Cleanup: No OS handles allocated; caller retains `OwnedHandle`.
        // 3. Bounds: Only scalar HANDLE and zero flags passed.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` return maps immediately into `OuwfError::IoctlFailed`.
        let status =
            unsafe { DetachVirtualDisk(handle.as_raw(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
        if status != 0 {
            Err(win32_error_to_ouwf(status))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn physical_path_win32(
        handle: &OwnedHandle,
        max_chars: usize,
    ) -> Result<String, OuwfError> {
        let byte_cap = u32::try_from(max_chars.saturating_mul(2)).map_err(|_| {
            OuwfError::Config(ConfigError::InvalidValue(
                "VirtualDiskConfig max_physical_path_chars overflows u32 byte length",
            ))
        })?;
        let mut buf = vec![0u16; max_chars];
        let mut size_in_bytes: u32 = byte_cap;

        // SAFETY:
        // 1. Invariants: `handle.as_raw()` is an attached virtual disk HANDLE; `buf` holds `max_chars` aligned `u16` elements.
        // 2. Thread/Token Cleanup: No additional OS handles acquired.
        // 3. Bounds: `size_in_bytes` enters as exact buffer capacity (`buf.len() * 2`) and is validated inside `parse_utf16_path_buffer`.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` maps immediately into `OuwfError`; UTF-16 output is validated strictly.
        let status = unsafe {
            GetVirtualDiskPhysicalPath(handle.as_raw(), &mut size_in_bytes, buf.as_mut_ptr())
        };
        if status != 0 {
            return Err(win32_error_to_ouwf(status));
        }
        parse_utf16_path_buffer(&buf, size_in_bytes as usize)
    }
}

#[cfg(windows)]
use win32_impl::{
    attach_virtual_disk_win32, create_virtual_disk_win32, detach_virtual_disk_win32,
    open_virtual_disk_win32, physical_path_win32,
};
