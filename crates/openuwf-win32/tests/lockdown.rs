//! Host & Windows-Native Contract Tests for `openuwf-win32` Lockdown Subsystems
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

#[cfg(not(windows))]
use std::sync::{atomic::AtomicBool, Arc};

use openuwf_protocol::{ConfigError, OuwfError};
#[cfg(not(windows))]
use openuwf_win32::{
    clear_win32_clipboard, enforce_internal_single_display, DEFAULT_WFP_SESSION_NAME,
    STATUS_NOT_SUPPORTED,
};
use openuwf_win32::{
    delete_hklm_value, detect_hypervisor_cpuid, parse_cpuid_hypervisor_leaf, set_hklm_dword_value,
    set_pnp_device_enabled, set_service_start_type, set_window_display_affinity,
    should_suppress_ll_keystroke, terminate_process_by_pid, LowLevelKeyboardHookGuard,
    WfpFilterAction, WfpFilterSpec, WfpSessionHandle, DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE,
    DEFAULT_DISPLAY_AFFINITY_MONITOR, DEFAULT_DISPLAY_AFFINITY_NONE, DEFAULT_TERMINATION_EXIT_CODE,
    DEFAULT_WFP_FILTER_WEIGHT, SYSTEM_IDLE_PID, SYSTEM_KERNEL_PID,
};

#[test]
fn test_lockdown_handles_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<WfpSessionHandle>();
    assert_send_sync::<LowLevelKeyboardHookGuard>();
}

#[test]
fn test_wfp_filter_spec_validation_and_bounds() {
    let valid_v4 = WfpFilterSpec {
        name: String::from("Block DoH Quad9"),
        layer_v6: false,
        action: WfpFilterAction::Block,
        remote_ipv4_cidr: Some((0x0909_0909, 0xFFFF_FFFF)),
        remote_ipv6_cidr: None,
        protocol: Some(17),
        weight: DEFAULT_WFP_FILTER_WEIGHT,
    };
    assert!(valid_v4.validate().is_ok());

    let valid_v6 = WfpFilterSpec {
        name: String::from("Permit Lab v6"),
        layer_v6: true,
        action: WfpFilterAction::Permit,
        remote_ipv4_cidr: None,
        remote_ipv6_cidr: Some((
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )),
        protocol: None,
        weight: DEFAULT_WFP_FILTER_WEIGHT,
    };
    assert!(valid_v6.validate().is_ok());

    let empty_name = WfpFilterSpec {
        name: String::from("  "),
        ..valid_v4.clone()
    };
    assert!(empty_name.validate().is_err());

    let mismatch_v4_on_v6 = WfpFilterSpec {
        layer_v6: true,
        ..valid_v4.clone()
    };
    assert!(mismatch_v4_on_v6.validate().is_err());

    let mismatch_v6_on_v4 = WfpFilterSpec {
        layer_v6: false,
        ..valid_v6.clone()
    };
    assert!(mismatch_v6_on_v4.validate().is_err());

    let bad_prefix = WfpFilterSpec {
        remote_ipv6_cidr: Some(([0u8; 16], 129)),
        ..valid_v6
    };
    assert!(bad_prefix.validate().is_err());
}

#[test]
fn test_cpuid_hypervisor_parser_and_live_probe() {
    // Bit 31 clear -> bare metal
    let bare = parse_cpuid_hypervisor_leaf(0x7FFF_FFFF, None);
    assert!(!bare.hypervisor_present);
    assert!(bare.vendor_id.is_empty());

    // Bit 31 set with "KVMKVMKVM\0\0\0" (LE ebx="KVMK", ecx="VMKV", edx="M\0\0\0")
    let ebx = u32::from_le_bytes(*b"KVMK");
    let ecx = u32::from_le_bytes(*b"VMKV");
    let edx = u32::from_le_bytes(*b"M\0\0\0");
    let kvm = parse_cpuid_hypervisor_leaf(1 << 31, Some([0x4000_0001, ebx, ecx, edx]));
    assert!(kvm.hypervisor_present);
    assert_eq!(kvm.vendor_id, "KVMKVMKVM");

    let live = detect_hypervisor_cpuid();
    if !live.hypervisor_present {
        assert!(live.vendor_id.is_empty());
    }
}

#[test]
fn test_process_pnp_registry_scm_and_affinity_validate_before_os() {
    assert!(matches!(
        terminate_process_by_pid(SYSTEM_IDLE_PID, DEFAULT_TERMINATION_EXIT_CODE),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));
    assert!(matches!(
        terminate_process_by_pid(SYSTEM_KERNEL_PID, DEFAULT_TERMINATION_EXIT_CODE),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));

    assert!(set_pnp_device_enabled("", false).is_err());
    assert!(set_pnp_device_enabled("USB\\VID_00\0", false).is_err());
    assert!(set_service_start_type("", true).is_err());
    assert!(set_hklm_dword_value("", "Val", 1).is_err());
    assert!(set_hklm_dword_value("SOFTWARE\\OpenUWF", "", 1).is_err());
    assert!(delete_hklm_value("SOFTWARE\\OpenUWF", "").is_err());

    assert!(set_window_display_affinity(0, DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE).is_err());
    assert!(set_window_display_affinity(0x1000, 99).is_err());
    assert_eq!(DEFAULT_DISPLAY_AFFINITY_NONE, 0);
    assert_eq!(DEFAULT_DISPLAY_AFFINITY_MONITOR, 1);
    assert_eq!(DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE, 17);
}

#[test]
fn test_ll_keyboard_hook_classifier() {
    // VK_TAB = 0x09, VK_ESCAPE = 0x1B, VK_F4 = 0x73, VK_LWIN = 0x5B, VK_RWIN = 0x5C
    assert!(should_suppress_ll_keystroke(
        0x09, true, false, false, false
    )); // Alt+Tab
    assert!(should_suppress_ll_keystroke(
        0x73, true, false, false, false
    )); // Alt+F4
    assert!(should_suppress_ll_keystroke(
        0x1B, false, true, false, false
    )); // Ctrl+Esc
    assert!(should_suppress_ll_keystroke(0x1B, false, true, true, false)); // Ctrl+Shift+Esc
    assert!(should_suppress_ll_keystroke(
        0x5B, false, false, false, false
    )); // LWin
    assert!(should_suppress_ll_keystroke(
        0x5C, false, false, false, false
    )); // RWin
    assert!(!should_suppress_ll_keystroke(
        0x41, false, false, false, false
    )); // 'A'
    assert!(!should_suppress_ll_keystroke(
        0x09, false, false, false, false
    )); // Tab alone
}

#[cfg(not(windows))]
#[test]
fn test_lockdown_non_windows_returns_not_supported() {
    let expected = OuwfError::IoctlFailed {
        status: STATUS_NOT_SUPPORTED,
    };

    assert_eq!(
        WfpSessionHandle::open_dynamic(DEFAULT_WFP_SESSION_NAME).unwrap_err(),
        expected
    );
    assert_eq!(
        set_pnp_device_enabled(r"USB\VID_1234&PID_5678\0001", false).unwrap_err(),
        expected
    );
    assert_eq!(enforce_internal_single_display().unwrap_err(), expected);
    assert_eq!(
        terminate_process_by_pid(12345, DEFAULT_TERMINATION_EXIT_CODE).unwrap_err(),
        expected
    );
    assert_eq!(
        set_service_start_type("wuauserv", true).unwrap_err(),
        expected
    );
    assert_eq!(
        set_hklm_dword_value(
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate",
            1
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        delete_hklm_value(
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "NoAutoUpdate"
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(clear_win32_clipboard().unwrap_err(), expected);
    assert_eq!(
        set_window_display_affinity(0x1000, DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE).unwrap_err(),
        expected
    );
    assert_eq!(
        LowLevelKeyboardHookGuard::install(Arc::new(AtomicBool::new(true))).unwrap_err(),
        expected
    );
}

#[cfg(windows)]
#[test]
fn test_wfp_dynamic_session_and_hklm_dword_windows_roundtrip() {
    use openuwf_win32::DEFAULT_WFP_SESSION_NAME;

    let session = WfpSessionHandle::open_dynamic(DEFAULT_WFP_SESSION_NAME)
        .expect("open dynamic WFP BFE session");
    let spec = WfpFilterSpec {
        name: String::from("OpenUWF CI Ephemeral Block RFC5737"),
        layer_v6: false,
        action: WfpFilterAction::Block,
        // 192.0.2.1/32 (TEST-NET-1) UDP only, immediately removed below.
        remote_ipv4_cidr: Some((0xC000_0201, 0xFFFF_FFFF)),
        remote_ipv6_cidr: None,
        protocol: Some(17),
        weight: DEFAULT_WFP_FILTER_WEIGHT,
    };
    let filter_id = session
        .add_filter(&spec)
        .expect("add ephemeral WFP block filter");
    assert_ne!(filter_id, 0);
    session
        .remove_filter(filter_id)
        .expect("remove ephemeral WFP block filter");

    let subkey = format!(r"SOFTWARE\OpenUWF_CI_Test_{}", std::process::id());
    set_hklm_dword_value(&subkey, "CiProbe", 1).expect("set HKLM DWORD test probe");
    delete_hklm_value(&subkey, "CiProbe").expect("delete HKLM DWORD test probe");
    // Deleting non-existent value must remain idempotent.
    delete_hklm_value(&subkey, "CiProbe").expect("idempotent delete missing HKLM value");
}
