//! Host & Windows-Native Contract Tests for `openuwf-win32` IOCTL & FSCTL Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_protocol::{ConfigError, OuwfError, ProtocolError};
#[cfg(not(windows))]
use openuwf_win32::STATUS_NOT_SUPPORTED;
use openuwf_win32::{
    cluster_extents_to_lba_extents, parse_retrieval_pointers_buffer, FileClusterExtent,
    FileLbaExtent, FsctlRetrievalPointers, IoctlDeviceConfig, RetrievalPointersConfig,
    Win32DeviceHandle, DEFAULT_DEVICE_PATH, DEFAULT_MAX_IOCTL_IN_BYTES,
    DEFAULT_MAX_IOCTL_OUT_BYTES, DEFAULT_RETRIEVAL_MAX_EXTENTS,
};

fn build_retrieval_pointers_blob(starting_vcn: i64, pairs: &[(i64, i64)]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16 + pairs.len() * 16);
    bytes.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes()); // C struct alignment pad before i64
    bytes.extend_from_slice(&starting_vcn.to_le_bytes());
    for &(next_vcn, lcn) in pairs {
        bytes.extend_from_slice(&next_vcn.to_le_bytes());
        bytes.extend_from_slice(&lcn.to_le_bytes());
    }
    bytes
}

#[test]
fn test_win32_device_handle_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Win32DeviceHandle>();
}

#[test]
fn test_ioctl_device_config_defaults_and_validation() {
    let cfg = IoctlDeviceConfig::default();
    assert_eq!(cfg.device_path, DEFAULT_DEVICE_PATH);
    assert_eq!(cfg.max_in_bytes, DEFAULT_MAX_IOCTL_IN_BYTES);
    assert_eq!(cfg.max_out_bytes, DEFAULT_MAX_IOCTL_OUT_BYTES);
    assert!(cfg.validate().is_ok());

    let bad_prefix = IoctlDeviceConfig {
        device_path: String::from("C:\\OpenUWFControl"),
        ..IoctlDeviceConfig::default()
    };
    assert!(bad_prefix.validate().is_err());

    let blank_name = IoctlDeviceConfig {
        device_path: String::from(r"\\.\   "),
        ..IoctlDeviceConfig::default()
    };
    assert!(blank_name.validate().is_err());

    let nul_path = IoctlDeviceConfig {
        device_path: String::from("\\\\.\\OpenUWF\0Control"),
        ..IoctlDeviceConfig::default()
    };
    assert!(nul_path.validate().is_err());

    let zero_in = IoctlDeviceConfig {
        max_in_bytes: 0,
        ..IoctlDeviceConfig::default()
    };
    assert!(zero_in.validate().is_err());

    let zero_out = IoctlDeviceConfig {
        max_out_bytes: 0,
        ..IoctlDeviceConfig::default()
    };
    assert!(zero_out.validate().is_err());
}

#[test]
fn test_win32_device_handle_rejects_invalid_config_before_open() {
    let bad = IoctlDeviceConfig {
        device_path: String::from("not-a-device-path"),
        ..IoctlDeviceConfig::default()
    };
    let err = Win32DeviceHandle::open(&bad).unwrap_err();
    assert!(matches!(
        err,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_win32_device_handle_non_windows_returns_not_supported() {
    let err = Win32DeviceHandle::open_path(DEFAULT_DEVICE_PATH).unwrap_err();
    assert_eq!(
        err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[test]
fn test_retrieval_pointers_config_defaults_and_validation() {
    let cfg = RetrievalPointersConfig::default();
    assert!(cfg.validate().is_ok());

    let zero_init = RetrievalPointersConfig {
        initial_buffer_bytes: 0,
        ..RetrievalPointersConfig::default()
    };
    assert!(zero_init.validate().is_err());

    let inverted_bounds = RetrievalPointersConfig {
        initial_buffer_bytes: 8192,
        max_buffer_bytes: 4096,
        ..RetrievalPointersConfig::default()
    };
    assert!(inverted_bounds.validate().is_err());

    let zero_extents = RetrievalPointersConfig {
        max_extents: 0,
        ..RetrievalPointersConfig::default()
    };
    assert!(zero_extents.validate().is_err());
}

#[test]
fn test_parse_retrieval_pointers_buffer_happy_path_and_sparse() {
    let empty_blob = build_retrieval_pointers_blob(0, &[]);
    let empty =
        parse_retrieval_pointers_buffer(&empty_blob, DEFAULT_RETRIEVAL_MAX_EXTENTS).unwrap();
    assert!(empty.is_empty());

    let multi_blob = build_retrieval_pointers_blob(0, &[(16, 1000), (24, -1), (40, 2048)]);
    let extents =
        parse_retrieval_pointers_buffer(&multi_blob, DEFAULT_RETRIEVAL_MAX_EXTENTS).unwrap();
    assert_eq!(
        extents,
        vec![
            FileClusterExtent {
                start_vcn: 0,
                next_vcn: 16,
                lcn: 1000,
                cluster_count: 16,
            },
            FileClusterExtent {
                start_vcn: 16,
                next_vcn: 24,
                lcn: -1,
                cluster_count: 8,
            },
            FileClusterExtent {
                start_vcn: 24,
                next_vcn: 40,
                lcn: 2048,
                cluster_count: 16,
            },
        ]
    );
}

#[test]
fn test_parse_retrieval_pointers_buffer_rejects_malformed_and_hostile_inputs() {
    // Truncated header
    assert!(matches!(
        parse_retrieval_pointers_buffer(&[0u8; 15], DEFAULT_RETRIEVAL_MAX_EXTENTS),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Extent count exceeds max_extents bound
    let oversized = build_retrieval_pointers_blob(0, &[(4, 10), (8, 20)]);
    assert!(matches!(
        parse_retrieval_pointers_buffer(&oversized, 1),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Header claims 2 extents but buffer is truncated mid-record
    let mut truncated = build_retrieval_pointers_blob(0, &[(4, 10), (8, 20)]);
    truncated.pop();
    assert!(matches!(
        parse_retrieval_pointers_buffer(&truncated, DEFAULT_RETRIEVAL_MAX_EXTENTS),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));

    // Non-monotonic NextVcn (<= previous VCN)
    let non_monotonic = build_retrieval_pointers_blob(10, &[(10, 500)]);
    assert!(matches!(
        parse_retrieval_pointers_buffer(&non_monotonic, DEFAULT_RETRIEVAL_MAX_EXTENTS),
        Err(OuwfError::Protocol(ProtocolError::Deserialization(_)))
    ));
}

#[test]
fn test_cluster_extents_to_lba_extents_conversion_and_guards() {
    let clusters = vec![
        FileClusterExtent {
            start_vcn: 0,
            next_vcn: 16,
            lcn: 100,
            cluster_count: 16,
        },
        FileClusterExtent {
            start_vcn: 16,
            next_vcn: 24,
            lcn: 500,
            cluster_count: 8,
        },
    ];
    let lbas = cluster_extents_to_lba_extents(&clusters, 8, 2048).unwrap();
    assert_eq!(
        lbas,
        vec![
            FileLbaExtent {
                starting_lba: 2048 + 100 * 8,
                sector_count: 16 * 8,
            },
            FileLbaExtent {
                starting_lba: 2048 + 500 * 8,
                sector_count: 8 * 8,
            },
        ]
    );

    assert!(cluster_extents_to_lba_extents(&clusters, 0, 0).is_err());

    let sparse = vec![FileClusterExtent {
        start_vcn: 0,
        next_vcn: 8,
        lcn: -1,
        cluster_count: 8,
    }];
    assert!(cluster_extents_to_lba_extents(&sparse, 8, 0).is_err());

    let overflow = vec![FileClusterExtent {
        start_vcn: 0,
        next_vcn: 10,
        lcn: i64::MAX,
        cluster_count: 10,
    }];
    assert!(cluster_extents_to_lba_extents(&overflow, 8, 0).is_err());
}

#[test]
fn test_fsctl_retrieval_pointers_validates_paths_before_syscall() {
    let cfg = RetrievalPointersConfig::default();

    let empty = FsctlRetrievalPointers::query_lba_extents("", &cfg).unwrap_err();
    assert!(matches!(
        empty,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));

    let nul =
        FsctlRetrievalPointers::query_lba_extents("C:\\ProgramData\\a\0b.vhdx", &cfg).unwrap_err();
    assert!(matches!(
        nul,
        OuwfError::Config(ConfigError::InvalidValue(_))
    ));

    let no_drive =
        FsctlRetrievalPointers::query_lba_extents("\\relative\\file.vhdx", &cfg).unwrap_err();
    assert!(matches!(no_drive, OuwfError::InvalidVolume(_)));
}

#[cfg(not(windows))]
#[test]
fn test_fsctl_retrieval_pointers_non_windows_returns_not_supported() {
    let err = FsctlRetrievalPointers::query_lba_extents(
        r"C:\ProgramData\OpenUWF\ThawSpace.vhdx",
        &RetrievalPointersConfig::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[cfg(windows)]
#[test]
fn test_fsctl_retrieval_pointers_windows_real_file_extents() {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "openuwf_fsctl_test_{}_{nonce}.bin",
        std::process::id()
    ));
    let _guard = TempFileGuard(path.clone());

    {
        let mut f = std::fs::File::create(&path).expect("create temp test file");
        // Write 32 KiB of non-zero data so NTFS allocates non-resident clusters (not MFT-resident).
        let payload = vec![0xA5u8; 32 * 1024];
        f.write_all(&payload).expect("write payload");
        f.sync_all().expect("sync temp file to volume");
    }

    let path_str = path.to_str().expect("UTF-8 temp file path");
    let cfg = RetrievalPointersConfig::default();

    let clusters = FsctlRetrievalPointers::query_cluster_extents(path_str, &cfg)
        .expect("query_cluster_extents on live Windows file");
    assert!(
        !clusters.is_empty(),
        "expected non-resident cluster extents for 32 KiB file"
    );
    assert!(clusters.iter().any(|c| c.lcn >= 0 && c.cluster_count > 0));

    let lbas = FsctlRetrievalPointers::query_lba_extents(path_str, &cfg)
        .expect("query_lba_extents on live Windows file");
    assert!(!lbas.is_empty());
    let total_sectors: u64 = lbas.iter().map(|e| e.sector_count).sum();
    assert!(
        total_sectors >= 64,
        "expected >= 64 512-byte sectors for 32 KiB file, got {total_sectors}"
    );
}
