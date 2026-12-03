//! Win32 Device Handle, IOCTL Transport & NTFS/ReFS `FSCTL_GET_RETRIEVAL_POINTERS` Shims
//!
//! Provides an RAII `Win32DeviceHandle` (`CreateFileW` + `DeviceIoControl`) and extent-mapping
//! helper `FsctlRetrievalPointers` (`FSCTL_GET_RETRIEVAL_POINTERS` + `GetDiskFreeSpaceW`).
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::{ConfigError, OuwfError, ProtocolError};

use crate::{encode_utf16_null_terminated, STATUS_NOT_SUPPORTED};

/// Default Win32 symbolic link exposed by the OpenUWF control device.
pub const DEFAULT_DEVICE_PATH: &str = r"\\.\OpenUWFControl";
/// Default upper bound on IOCTL input payloads (16 MiB).
pub const DEFAULT_MAX_IOCTL_IN_BYTES: usize = 16 * 1024 * 1024;
/// Default upper bound on IOCTL output payloads (16 MiB).
pub const DEFAULT_MAX_IOCTL_OUT_BYTES: usize = 16 * 1024 * 1024;
/// Initial output buffer allocation for `FSCTL_GET_RETRIEVAL_POINTERS`.
pub const DEFAULT_RETRIEVAL_INITIAL_CAPACITY_BYTES: usize = 4096;
/// Maximum parsed extent count permitted per retrieval-pointers query.
pub const DEFAULT_RETRIEVAL_MAX_EXTENTS: usize = 65_536;
/// Maximum exponential buffer-growth retries when the kernel requests a larger buffer.
pub const DEFAULT_RETRIEVAL_GROWTH_RETRIES: usize = 8;

const RETRIEVAL_HEADER_BYTES: usize = 16;
const RETRIEVAL_ENTRY_BYTES: usize = 16;

/// Validated configuration governing a `Win32DeviceHandle` IOCTL channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoctlDeviceConfig {
    pub device_path: String,
    pub max_in_bytes: usize,
    pub max_out_bytes: usize,
}

impl Default for IoctlDeviceConfig {
    fn default() -> Self {
        Self {
            device_path: String::from(DEFAULT_DEVICE_PATH),
            max_in_bytes: DEFAULT_MAX_IOCTL_IN_BYTES,
            max_out_bytes: DEFAULT_MAX_IOCTL_OUT_BYTES,
        }
    }
}

impl IoctlDeviceConfig {
    /// Validates Win32 device namespace prefix, NUL absence, and buffer size bounds.
    pub fn validate(&self) -> Result<(), OuwfError> {
        let trimmed = self.device_path.trim();
        let rest = trimmed
            .strip_prefix(r"\\.\")
            .or_else(|| trimmed.strip_prefix(r"\\?\"));
        let Some(suffix) = rest else {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Win32 device_path must start with \\\\.\\ or \\\\?\\",
            )));
        };
        if suffix.trim().is_empty() {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Win32 device_path suffix must not be empty",
            )));
        }
        if trimmed.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "Win32 device_path must not contain interior NUL characters",
            )));
        }
        if self.max_in_bytes == 0 || self.max_out_bytes == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "IOCTL max_in_bytes and max_out_bytes must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Configuration and safety bounds for `FSCTL_GET_RETRIEVAL_POINTERS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetrievalPointersConfig {
    pub initial_buffer_bytes: usize,
    pub max_buffer_bytes: usize,
    pub max_extents: usize,
    pub max_growth_retries: usize,
    pub volume_sector_offset: u64,
}

impl Default for RetrievalPointersConfig {
    fn default() -> Self {
        Self {
            initial_buffer_bytes: DEFAULT_RETRIEVAL_INITIAL_CAPACITY_BYTES,
            max_buffer_bytes: DEFAULT_MAX_IOCTL_OUT_BYTES,
            max_extents: DEFAULT_RETRIEVAL_MAX_EXTENTS,
            max_growth_retries: DEFAULT_RETRIEVAL_GROWTH_RETRIES,
            volume_sector_offset: 0,
        }
    }
}

impl RetrievalPointersConfig {
    /// Validates retrieval-pointer buffer capacities and extent limits.
    pub fn validate(&self) -> Result<(), OuwfError> {
        if self.initial_buffer_bytes < RETRIEVAL_HEADER_BYTES {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "RetrievalPointersConfig initial_buffer_bytes must be at least 16 bytes",
            )));
        }
        if self.max_buffer_bytes < self.initial_buffer_bytes {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "RetrievalPointersConfig max_buffer_bytes must be >= initial_buffer_bytes",
            )));
        }
        if self.max_extents == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "RetrievalPointersConfig max_extents must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Decoded cluster extent entry from `RETRIEVAL_POINTERS_BUFFER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClusterExtent {
    pub start_vcn: i64,
    pub next_vcn: i64,
    pub lcn: i64,
    pub cluster_count: u64,
}

/// Physical disk sector extent ready for kernel passthrough registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLbaExtent {
    pub starting_lba: u64,
    pub sector_count: u64,
}

/// Thread-safe RAII Win32 device handle wrapping `CreateFileW` + `DeviceIoControl`.
#[derive(Debug)]
pub struct Win32DeviceHandle {
    config: IoctlDeviceConfig,
    #[cfg(windows)]
    handle: std::sync::Mutex<crate::handle::OwnedHandle>,
}

impl Win32DeviceHandle {
    /// Validates `config` and opens the target Win32 device handle with RAII cleanup.
    pub fn open(config: &IoctlDeviceConfig) -> Result<Self, OuwfError> {
        config.validate()?;
        let path_wide = encode_utf16_null_terminated(config.device_path.trim())?;

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
            let owned = open_win32_file_handle(&path_wide, GENERIC_READ | GENERIC_WRITE)?;
            Ok(Self {
                config: config.clone(),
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

    /// Convenience constructor opening `device_path` with `IoctlDeviceConfig::default()` bounds.
    pub fn open_path(device_path: &str) -> Result<Self, OuwfError> {
        let config = IoctlDeviceConfig {
            device_path: device_path.to_owned(),
            ..IoctlDeviceConfig::default()
        };
        Self::open(&config)
    }

    /// Returns the validated configuration governing this handle.
    pub fn config(&self) -> &IoctlDeviceConfig {
        &self.config
    }

    /// Executes a synchronous `DeviceIoControl` transaction bounded by `IoctlDeviceConfig`.
    pub fn transact_ioctl(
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

        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("Win32DeviceHandle lock poisoned"))
            })?;
            let mut out_buf = vec![0u8; out_capacity];
            let returned = call_device_io_control_raw(&guard, ioctl_code, in_buffer, &mut out_buf)
                .map_err(|(win32_err, _)| crate::win32_error_to_ouwf(win32_err))?;
            out_buf.truncate(returned);
            Ok(out_buf)
        }
        #[cfg(not(windows))]
        {
            let _ = (ioctl_code, in_buffer, out_capacity);
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

/// Parses a Windows `RETRIEVAL_POINTERS_BUFFER` byte slice into validated cluster extents.
///
/// Layout (64-bit / 32-bit standard Win32 C ABI alignment):
/// - `[0..4]`: `ExtentCount` (`u32`, little-endian)
/// - `[4..8]`: alignment padding
/// - `[8..16]`: `StartingVcn` (`i64`, little-endian)
/// - `[16..]`: `ExtentCount` pairs of `{ NextVcn: i64, Lcn: i64 }` (16 bytes each)
pub fn parse_retrieval_pointers_buffer(
    bytes: &[u8],
    max_extents: usize,
) -> Result<Vec<FileClusterExtent>, OuwfError> {
    if bytes.len() < RETRIEVAL_HEADER_BYTES {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            String::from("RETRIEVAL_POINTERS_BUFFER truncated below 16-byte header"),
        )));
    }

    let extent_count = u32::from_le_bytes(
        bytes[0..4]
            .try_into()
            .map_err(|_| OuwfError::Protocol(ProtocolError::Deserialization(String::new())))?,
    ) as usize;
    if extent_count > max_extents {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            format!(
                "RETRIEVAL_POINTERS_BUFFER extent count {extent_count} exceeds limit {max_extents}"
            ),
        )));
    }

    let required_len = extent_count
        .checked_mul(RETRIEVAL_ENTRY_BYTES)
        .and_then(|n| n.checked_add(RETRIEVAL_HEADER_BYTES))
        .ok_or_else(|| {
            OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                "RETRIEVAL_POINTERS_BUFFER size arithmetic overflow",
            )))
        })?;
    if bytes.len() < required_len {
        return Err(OuwfError::Protocol(ProtocolError::Deserialization(
            format!(
                "RETRIEVAL_POINTERS_BUFFER truncated: expected {required_len} bytes, got {}",
                bytes.len()
            ),
        )));
    }

    let mut prev_vcn = i64::from_le_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| OuwfError::Protocol(ProtocolError::Deserialization(String::new())))?,
    );
    let mut extents = Vec::with_capacity(extent_count);

    for idx in 0..extent_count {
        let base = RETRIEVAL_HEADER_BYTES + idx * RETRIEVAL_ENTRY_BYTES;
        let next_vcn = i64::from_le_bytes(
            bytes[base..base + 8]
                .try_into()
                .map_err(|_| OuwfError::Protocol(ProtocolError::Deserialization(String::new())))?,
        );
        let lcn = i64::from_le_bytes(
            bytes[base + 8..base + 16]
                .try_into()
                .map_err(|_| OuwfError::Protocol(ProtocolError::Deserialization(String::new())))?,
        );

        let delta = next_vcn.checked_sub(prev_vcn).ok_or_else(|| {
            OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                "RETRIEVAL_POINTERS_BUFFER VCN arithmetic overflow",
            )))
        })?;
        if delta <= 0 {
            return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                format!(
                    "RETRIEVAL_POINTERS_BUFFER non-monotonic VCN at index {idx}: prev={prev_vcn}, next={next_vcn}"
                ),
            )));
        }

        extents.push(FileClusterExtent {
            start_vcn: prev_vcn,
            next_vcn,
            lcn,
            cluster_count: delta as u64,
        });
        prev_vcn = next_vcn;
    }

    Ok(extents)
}

/// Converts cluster extents to contiguous volume-relative (or partition-offset) LBA extents.
pub fn cluster_extents_to_lba_extents(
    extents: &[FileClusterExtent],
    sectors_per_cluster: u32,
    volume_sector_offset: u64,
) -> Result<Vec<FileLbaExtent>, OuwfError> {
    if sectors_per_cluster == 0 {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "sectors_per_cluster must be non-zero",
        )));
    }
    let spc = u64::from(sectors_per_cluster);
    let mut out = Vec::with_capacity(extents.len());

    for ext in extents {
        if ext.lcn < 0 {
            return Err(OuwfError::IpcTransport(String::from(
                "Sparse or virtual unallocated extent (LCN < 0) cannot be registered for passthrough",
            )));
        }
        let cluster_lba = (ext.lcn as u64).checked_mul(spc).ok_or_else(|| {
            OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                "LBA extent start multiplication overflow",
            )))
        })?;
        let starting_lba = volume_sector_offset
            .checked_add(cluster_lba)
            .ok_or_else(|| {
                OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                    "LBA extent start addition overflow",
                )))
            })?;
        let sector_count = ext.cluster_count.checked_mul(spc).ok_or_else(|| {
            OuwfError::Protocol(ProtocolError::Deserialization(String::from(
                "LBA extent sector count overflow",
            )))
        })?;

        out.push(FileLbaExtent {
            starting_lba,
            sector_count,
        });
    }

    Ok(out)
}

fn validate_volume_file_path(file_path: &str) -> Result<String, OuwfError> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Target file_path for FSCTL_GET_RETRIEVAL_POINTERS must not be empty",
        )));
    }
    if trimmed.contains('\0') {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Target file_path must not contain interior NUL characters",
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        Ok(format!("{drive}:\\"))
    } else {
        Err(OuwfError::InvalidVolume('?'))
    }
}

/// Queries physical file cluster/LBA extents via Win32 `FSCTL_GET_RETRIEVAL_POINTERS`.
pub struct FsctlRetrievalPointers;

impl FsctlRetrievalPointers {
    /// Queries cluster extents (`VCN -> LCN`) for `file_path` on Windows.
    pub fn query_cluster_extents(
        file_path: &str,
        cfg: &RetrievalPointersConfig,
    ) -> Result<Vec<FileClusterExtent>, OuwfError> {
        cfg.validate()?;
        let _root_dir = validate_volume_file_path(file_path)?;
        let path_wide = encode_utf16_null_terminated(file_path.trim())?;

        #[cfg(windows)]
        {
            query_cluster_extents_win32(&path_wide, cfg)
        }
        #[cfg(not(windows))]
        {
            let _ = path_wide;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Queries physical LBA extents for `file_path` using `FSCTL_GET_RETRIEVAL_POINTERS`
    /// paired with `GetDiskFreeSpaceW`.
    pub fn query_lba_extents(
        file_path: &str,
        cfg: &RetrievalPointersConfig,
    ) -> Result<Vec<FileLbaExtent>, OuwfError> {
        cfg.validate()?;
        let root_dir = validate_volume_file_path(file_path)?;
        let path_wide = encode_utf16_null_terminated(file_path.trim())?;
        let root_wide = encode_utf16_null_terminated(&root_dir)?;

        #[cfg(windows)]
        {
            let clusters = query_cluster_extents_win32(&path_wide, cfg)?;
            let spc = query_sectors_per_cluster_win32(&root_wide)?;
            cluster_extents_to_lba_extents(&clusters, spc, cfg.volume_sector_offset)
        }
        #[cfg(not(windows))]
        {
            let _ = (path_wide, root_wide);
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn open_win32_file_handle(
    path_wide: &[u16],
    desired_access: u32,
) -> Result<crate::handle::OwnedHandle, OuwfError> {
    use core::ptr::{null, null_mut};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    // SAFETY:
    // 1. Invariants: `path_wide` was created by `encode_utf16_null_terminated` and is NUL-terminated.
    // 2. Thread/Token Cleanup: Returned handle is wrapped in `OwnedHandle` ensuring `CloseHandle` on Drop.
    // 3. Bounds: SecurityAttributes and TemplateFile are NULL; string terminates at 0u16.
    // 4. Error Propagation: Null / `INVALID_HANDLE_VALUE` checks `GetLastError()` immediately into `OuwfError`.
    let raw = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    crate::handle::OwnedHandle::from_raw(raw).map_err(crate::win32_error_to_ouwf)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn call_device_io_control_raw(
    handle: &crate::handle::OwnedHandle,
    ioctl_code: u32,
    in_buf: &[u8],
    out_buf: &mut [u8],
) -> Result<usize, (u32, usize)> {
    use core::ffi::c_void;
    use core::ptr::null_mut;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let in_ptr: *const c_void = if in_buf.is_empty() {
        core::ptr::null()
    } else {
        in_buf.as_ptr().cast()
    };
    let in_len = u32::try_from(in_buf.len()).map_err(|_| (87u32, 0usize))?;
    let out_len = u32::try_from(out_buf.len()).map_err(|_| (87u32, 0usize))?;
    let mut bytes_returned: u32 = 0;

    // SAFETY:
    // 1. Invariants: `handle.as_raw()` is a valid open `OwnedHandle`; `in_ptr` and `out_buf` match their passed byte lengths.
    // 2. Thread/Token Cleanup: Synchronous overlapped=NULL call; caller continues holding `OwnedHandle` RAII guard.
    // 3. Bounds: `in_len` and `out_len` are `u32::try_from` exact slice lengths; returned `bytes_returned` is clamped to `out_buf.len()`.
    // 4. Error Propagation: BOOL == 0 reads `GetLastError()` immediately and preserves `bytes_returned` only within `out_buf.len()`.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw(),
            ioctl_code,
            in_ptr,
            in_len,
            out_buf.as_mut_ptr().cast(),
            out_len,
            &mut bytes_returned,
            null_mut(),
        )
    };
    let clamped = (bytes_returned as usize).min(out_buf.len());
    if ok == 0 {
        Err((crate::handle::last_error(), clamped))
    } else {
        Ok(clamped)
    }
}

#[cfg(windows)]
fn query_cluster_extents_win32(
    path_wide: &[u16],
    cfg: &RetrievalPointersConfig,
) -> Result<Vec<FileClusterExtent>, OuwfError> {
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, GENERIC_READ,
    };
    use windows_sys::Win32::System::Ioctl::FSCTL_GET_RETRIEVAL_POINTERS;

    let file = open_win32_file_handle(path_wide, GENERIC_READ)?;
    let mut buf_size = cfg.initial_buffer_bytes;
    let mut out_buf = vec![0u8; buf_size];
    let mut next_vcn: i64 = 0;
    let mut growth_retries = 0usize;
    let mut all_extents: Vec<FileClusterExtent> = Vec::new();

    for _ in 0..=cfg.max_extents {
        let in_buf = next_vcn.to_le_bytes();
        match call_device_io_control_raw(&file, FSCTL_GET_RETRIEVAL_POINTERS, &in_buf, &mut out_buf)
        {
            Ok(written) => {
                let remaining = cfg.max_extents.saturating_sub(all_extents.len());
                let chunk = parse_retrieval_pointers_buffer(&out_buf[..written], remaining)?;
                all_extents.extend(chunk);
                return Ok(all_extents);
            }
            Err((ERROR_HANDLE_EOF, _)) => return Ok(all_extents),
            Err((ERROR_MORE_DATA, written)) if written >= RETRIEVAL_HEADER_BYTES => {
                let remaining = cfg.max_extents.saturating_sub(all_extents.len());
                let chunk = parse_retrieval_pointers_buffer(&out_buf[..written], remaining)?;
                let Some(last) = chunk.last() else {
                    return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                        String::from(
                            "FSCTL_GET_RETRIEVAL_POINTERS returned empty chunk on ERROR_MORE_DATA",
                        ),
                    )));
                };
                if last.next_vcn <= next_vcn {
                    return Err(OuwfError::Protocol(ProtocolError::Deserialization(
                        String::from("FSCTL_GET_RETRIEVAL_POINTERS failed to advance VCN cursor"),
                    )));
                }
                next_vcn = last.next_vcn;
                all_extents.extend(chunk);
            }
            Err((ERROR_MORE_DATA | ERROR_INSUFFICIENT_BUFFER, _)) => {
                growth_retries += 1;
                if growth_retries > cfg.max_growth_retries || buf_size >= cfg.max_buffer_bytes {
                    return Err(crate::win32_error_to_ouwf(ERROR_MORE_DATA));
                }
                buf_size = (buf_size.saturating_mul(2)).min(cfg.max_buffer_bytes);
                out_buf.resize(buf_size, 0);
            }
            Err((win32_err, _)) => return Err(crate::win32_error_to_ouwf(win32_err)),
        }
    }

    Err(OuwfError::Protocol(ProtocolError::Deserialization(
        format!(
            "FSCTL_GET_RETRIEVAL_POINTERS exceeded configured max_extents ({})",
            cfg.max_extents
        ),
    )))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_sectors_per_cluster_win32(root_wide: &[u16]) -> Result<u32, OuwfError> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceW;

    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    let mut free_clusters: u32 = 0;
    let mut total_clusters: u32 = 0;

    // SAFETY:
    // 1. Invariants: `root_wide` is NUL-terminated UTF-16 drive root (e.g. `C:\`); all four u32 out-pointers are stack-aligned.
    // 2. Thread/Token Cleanup: Pure query API; allocates no kernel handles or buffers.
    // 3. Bounds: Each out-pointer receives a single scalar `u32`.
    // 4. Error Propagation: BOOL == 0 checks `GetLastError()` immediately; zero sectors_per_cluster is rejected.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            root_wide.as_ptr(),
            &mut sectors_per_cluster,
            &mut bytes_per_sector,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if ok == 0 {
        return Err(crate::win32_error_to_ouwf(crate::handle::last_error()));
    }
    if sectors_per_cluster == 0 {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "GetDiskFreeSpaceW reported zero sectors per cluster",
        )));
    }
    Ok(sectors_per_cluster)
}
