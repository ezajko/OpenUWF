//! Host & Windows-Native Contract Tests for `openuwf-win32` VirtDisk (`vhd.rs`) Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_protocol::{ConfigError, OuwfError, ProtocolError, ThawSpaceConfig};
#[cfg(not(windows))]
use openuwf_win32::STATUS_NOT_SUPPORTED;
use openuwf_win32::{
    map_win32_error_to_ntstatus, parse_utf16_path_buffer, VirtualDiskConfig, VirtualDiskHandle,
    DEFAULT_VHD_BLOCK_SIZE_BYTES, DEFAULT_VHD_MAX_SIZE_MB, DEFAULT_VHD_MIN_SIZE_MB,
    DEFAULT_VHD_PHYSICAL_PATH_CHARS, DEFAULT_VHD_SECTOR_SIZE_BYTES,
};

#[test]
fn test_virtual_disk_handle_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<VirtualDiskHandle>();
}

#[test]
fn test_virtual_disk_config_defaults_and_validation() {
    let cfg = VirtualDiskConfig::default();
    assert_eq!(cfg.sector_size_bytes, DEFAULT_VHD_SECTOR_SIZE_BYTES);
    assert_eq!(cfg.block_size_bytes, DEFAULT_VHD_BLOCK_SIZE_BYTES);
    assert_eq!(cfg.max_physical_path_chars, DEFAULT_VHD_PHYSICAL_PATH_CHARS);
    assert!(cfg.full_physical_allocation);
    assert!(cfg.permanent_lifetime);
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.maximum_size_bytes().unwrap(), cfg.size_mb * 1024 * 1024);

    let ts = ThawSpaceConfig {
        enabled: true,
        vhdx_path: String::from(r"D:\OpenUWF\ThawSpace.VHDX"),
        size_mb: 256,
        ..ThawSpaceConfig::default()
    };
    let from_ts = VirtualDiskConfig::from_thaw_space(&ts).unwrap();
    assert_eq!(from_ts.vhdx_path, ts.vhdx_path);
    assert_eq!(from_ts.size_mb, 256);

    let bad_ext = VirtualDiskConfig {
        vhdx_path: String::from(r"C:\OpenUWF\thawspace.vhd"),
        ..VirtualDiskConfig::default()
    };
    assert!(bad_ext.validate().is_err());

    let too_small = VirtualDiskConfig {
        size_mb: DEFAULT_VHD_MIN_SIZE_MB - 1,
        ..VirtualDiskConfig::default()
    };
    assert!(too_small.validate().is_err());

    let too_large = VirtualDiskConfig {
        size_mb: DEFAULT_VHD_MAX_SIZE_MB + 1,
        ..VirtualDiskConfig::default()
    };
    assert!(too_large.validate().is_err());

    let bad_sector = VirtualDiskConfig {
        sector_size_bytes: 1024,
        ..VirtualDiskConfig::default()
    };
    assert!(bad_sector.validate().is_err());

    let zero_depth = VirtualDiskConfig {
        rw_depth: 0,
        ..VirtualDiskConfig::default()
    };
    assert!(zero_depth.validate().is_err());

    let tiny_buf = VirtualDiskConfig {
        max_physical_path_chars: 8,
        ..VirtualDiskConfig::default()
    };
    assert!(tiny_buf.validate().is_err());
}

#[test]
fn test_parse_utf16_path_buffer_boundaries() {
    let mut wide: Vec<u16> = r"\\.\PhysicalDrive2".encode_utf16().collect();
    wide.extend_from_slice(&[0, 0, 0]);
    let decoded = parse_utf16_path_buffer(&wide, (wide.len() - 1) * 2).unwrap();
    assert_eq!(decoded, r"\\.\PhysicalDrive2");

    // Odd byte count rejected
    assert!(matches!(
        parse_utf16_path_buffer(&wide, 5),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Oversized byte_len rejected
    assert!(matches!(
        parse_utf16_path_buffer(&wide, wide.len() * 2 + 2),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Empty decoded string rejected
    assert!(matches!(
        parse_utf16_path_buffer(&[0u16, 0u16], 4),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Unpaired UTF-16 surrogate rejected
    assert!(matches!(
        parse_utf16_path_buffer(&[0xD800u16, 0u16], 4),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));
}

#[test]
fn test_virtual_disk_rejects_invalid_config_and_maps_file_exists() {
    assert_eq!(map_win32_error_to_ntstatus(80), 0xC000_0035);

    let invalid = VirtualDiskConfig {
        vhdx_path: String::from("not_a_vhdx.txt"),
        ..VirtualDiskConfig::default()
    };
    assert!(matches!(
        VirtualDiskHandle::create_fixed(&invalid),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));
    assert!(matches!(
        VirtualDiskHandle::open(&invalid),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_virtual_disk_non_windows_returns_not_supported() {
    let cfg = VirtualDiskConfig::default();
    assert_eq!(
        VirtualDiskHandle::create_fixed(&cfg).unwrap_err(),
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
    assert_eq!(
        VirtualDiskHandle::open(&cfg).unwrap_err(),
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[cfg(windows)]
#[test]
fn test_virtual_disk_windows_fixed_vhdx_create_attach_open_detach() {
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempVhdxGuard(std::path::PathBuf);
    impl Drop for TempVhdxGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "openuwf_ci_thaw_{}_{nonce}.vhdx",
        std::process::id()
    ));
    let _guard = TempVhdxGuard(path.clone());

    let cfg = VirtualDiskConfig {
        vhdx_path: path.to_string_lossy().into_owned(),
        size_mb: DEFAULT_VHD_MIN_SIZE_MB,
        permanent_lifetime: false,
        ..VirtualDiskConfig::default()
    };

    {
        let disk = VirtualDiskHandle::create_fixed(&cfg).expect("CreateVirtualDisk fixed VHDX");
        disk.attach(&cfg).expect("AttachVirtualDisk");
        let phys = disk
            .physical_path(cfg.max_physical_path_chars)
            .expect("GetVirtualDiskPhysicalPath");
        assert!(
            phys.to_ascii_lowercase().contains("physicaldrive"),
            "unexpected physical path: {phys}"
        );
        disk.detach().expect("DetachVirtualDisk");
    }

    {
        let reopened = VirtualDiskHandle::open(&cfg).expect("OpenVirtualDisk");
        reopened
            .attach(&cfg)
            .expect("AttachVirtualDisk on reopened handle");
        let phys = reopened
            .physical_path(cfg.max_physical_path_chars)
            .expect("GetVirtualDiskPhysicalPath on reopened handle");
        assert!(!phys.trim().is_empty());
        reopened
            .detach()
            .expect("DetachVirtualDisk on reopened handle");
    }
}
