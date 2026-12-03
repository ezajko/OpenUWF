//! Contract Tests for Safe `openuwf-service` Adapters Backing `openuwf-win32` Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use openuwf_protocol::{OpenUwfConfig, OuwfError, OverlayConfig, WatchdogConfig};
use openuwf_service::{
    DriverIoctlTransport, MockWriteFilterBackend, OpenUwfService, OverlayWatchdog,
    Win32DriverIoctlTransport, Win32ThawSpaceManager,
};
use openuwf_win32::{RetrievalPointersConfig, STATUS_NOT_SUPPORTED};

#[test]
fn test_win32_driver_transport_validates_device_path_upfront() {
    let mut cfg = OpenUwfConfig::default();
    assert!(Win32DriverIoctlTransport::from_service_config(&cfg.service).is_ok());

    cfg.service.driver_device_name = String::from("C:\\invalid-driver-path");
    assert!(Win32DriverIoctlTransport::from_service_config(&cfg.service).is_err());
}

#[cfg(not(windows))]
#[test]
fn test_openuwf_service_win32_driver_lazy_open_non_windows_parity() {
    let cfg = OpenUwfConfig::default();
    let service = OpenUwfService::new_win32_driver(cfg).unwrap();
    let err = service.backend.get_status().unwrap_err();
    assert_eq!(
        err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[test]
fn test_win32_driver_transport_rejects_oversized_ioctl_buffers() {
    let transport =
        Win32DriverIoctlTransport::from_service_config(&OpenUwfConfig::default().service).unwrap();
    let err = transport.transact_ioctl(0x1234, &[], 0).unwrap_err();
    assert!(matches!(err, OuwfError::Config(_)));
}

#[test]
fn test_watchdog_trigger_critical_reboot_validates_message_contract() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let watchdog = OverlayWatchdog::new(
        backend,
        OverlayConfig::default(),
        WatchdogConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );

    let bad_err = watchdog
        .trigger_critical_reboot(Some("   "), true)
        .unwrap_err();
    assert!(matches!(bad_err, OuwfError::Config(_)));

    #[cfg(not(windows))]
    {
        let err = watchdog.trigger_critical_reboot(None, true).unwrap_err();
        assert_eq!(
            err,
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }
}

#[test]
fn test_win32_thaw_space_query_file_lba_extents_contract() {
    let cfg = RetrievalPointersConfig::default();
    let invalid = Win32ThawSpaceManager::query_file_lba_extents("not-a-drive-path", &cfg);
    assert!(matches!(invalid, Err(OuwfError::InvalidVolume(_))));

    #[cfg(not(windows))]
    {
        let err = Win32ThawSpaceManager::query_file_lba_extents(
            r"C:\ProgramData\OpenUWF\ThawSpace.vhdx",
            &cfg,
        )
        .unwrap_err();
        assert_eq!(
            err,
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }
}
