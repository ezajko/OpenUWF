//! Contract Tests for Safe `openuwf-service` Win32 Lockdown Hooks (`#![forbid(unsafe_code)]`)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_protocol::lockdown::{NetworkPolicy, TrafficFilterMode, UpdatePolicy};
#[cfg(not(windows))]
use openuwf_protocol::OuwfError;
use openuwf_service::lockdown::{
    NetworkContainmentEngine, PnpPeripheralControlEngine, ProcessSentinel, UpdateContainmentEngine,
    WfpNetworkContainmentEngine, Win32DesktopShellEngine, WindowsUpdateController,
};
#[cfg(not(windows))]
use openuwf_win32::{DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE, STATUS_NOT_SUPPORTED};

#[test]
fn test_service_lockdown_live_hooks_host_parity() {
    let mut wfp = WfpNetworkContainmentEngine::new();
    let net = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("10.0.0.0/8")],
        ..NetworkPolicy::default()
    };
    wfp.apply_policy(&net).unwrap();

    #[cfg(not(windows))]
    {
        assert_eq!(
            wfp.install_live_wfp_rules().unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }

    let _pnp = PnpPeripheralControlEngine::new();
    #[cfg(not(windows))]
    {
        assert_eq!(
            _pnp.enforce_live_device_block(r"USB\VID_046D&PID_C52B\0001", true)
                .unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
        assert_eq!(
            _pnp.enforce_live_single_display().unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }

    let sentinel = ProcessSentinel::new();
    let _hv = sentinel.detect_live_hypervisor();
    assert!(sentinel.terminate_live_pid(4).is_err());
    #[cfg(not(windows))]
    {
        assert_eq!(
            sentinel.terminate_live_pid(9999).unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }

    let mut update = WindowsUpdateController::with_home_sku_hardening();
    update.apply_policy(&UpdatePolicy::default()).unwrap();
    #[cfg(not(windows))]
    {
        assert_eq!(
            update.enforce_live_update_containment().unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
        assert_eq!(
            update.restore_live_update_containment().unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }

    let _desktop = Win32DesktopShellEngine::new();
    #[cfg(not(windows))]
    {
        assert_eq!(
            _desktop.enforce_live_clipboard_clear().unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
        assert_eq!(
            _desktop
                .apply_window_display_affinity(0x1000, DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE)
                .unwrap_err(),
            OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }
}
