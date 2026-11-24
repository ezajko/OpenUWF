//! TDD Test Suite for OpenUWF Decoupled WMI Provider (Spec 08 / ADR-011)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Target: root\openuwf CIM compatibility verification

use openuwf_protocol::OpenUwfConfig;
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
use openuwf_service::wmi::{
    OpenUwfWmiDispatcher, WmiInstance, WmiValue, WBEM_E_INVALID_CLASS,
    WBEM_E_INVALID_METHOD, WBEM_E_INVALID_PARAMETER, WBEM_E_NOT_FOUND, WBEM_S_NO_ERROR,
};
use std::collections::HashMap;
use std::sync::Arc;

fn setup_test_dispatcher() -> (OpenUwfWmiDispatcher, Arc<MockWriteFilterBackend>) {
    let config = OpenUwfConfig::default();
    let backend = Arc::new(MockWriteFilterBackend::default());
    let dispatcher = OpenUwfWmiDispatcher::new(backend.clone(), config);
    (dispatcher, backend)
}

#[test]
fn test_wmi_enumerate_filter_instances() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    let instances = dispatcher
        .enumerate_instances("UWF_Filter")
        .expect("UWF_Filter enumeration must succeed");

    assert_eq!(instances.len(), 1);
    match &instances[0] {
        WmiInstance::Filter(filter) => {
            assert_eq!(filter.id, "UWF_Filter");
            assert!(filter.current_enabled);
            assert!(filter.next_enabled);
            assert_eq!(filter.thaw_countdown, 0);
        }
        _ => panic!("Expected WmiInstance::Filter"),
    }
}

#[test]
fn test_wmi_enumerate_volume_instances() {
    let (dispatcher, backend) = setup_test_dispatcher();

    // Add a second volume 'D:'
    backend.protect_volume('D').unwrap();

    let instances = dispatcher
        .enumerate_instances("UWF_Volume")
        .expect("UWF_Volume enumeration must succeed");

    assert_eq!(instances.len(), 2);
    let mut drive_letters: Vec<String> = instances
        .iter()
        .filter_map(|inst| match inst {
            WmiInstance::Volume(v) => Some(v.drive_letter.clone()),
            _ => None,
        })
        .collect();
    drive_letters.sort();

    assert_eq!(drive_letters, vec!["C:", "D:"]);
}

#[test]
fn test_wmi_enumerate_overlay_instances() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    let instances = dispatcher
        .enumerate_instances("UWF_Overlay")
        .expect("UWF_Overlay enumeration must succeed");

    assert_eq!(instances.len(), 1);
    match &instances[0] {
        WmiInstance::Overlay(overlay) => {
            assert_eq!(overlay.id, "UWF_Overlay");
            assert_eq!(overlay.tier1_ram_max_bytes, 1024 * 1024 * 1024);
            assert_eq!(overlay.tier2_disk_max_bytes, 20 * 1024 * 1024 * 1024);
            assert_eq!(overlay.warning_threshold_percent, 80);
            assert_eq!(overlay.critical_reboot_threshold_percent, 92);
        }
        _ => panic!("Expected WmiInstance::Overlay"),
    }
}

#[test]
fn test_wmi_enumerate_invalid_class() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    let err = dispatcher
        .enumerate_instances("Win32_NonExistent")
        .unwrap_err();
    assert_eq!(err, WBEM_E_INVALID_CLASS);
}

#[test]
fn test_wmi_get_instance_by_key() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    // Valid singleton lookup
    let filter = dispatcher.get_instance("UWF_Filter", "UWF_Filter").unwrap();
    assert!(matches!(filter, WmiInstance::Filter(_)));

    // Valid volume lookup
    let volume = dispatcher.get_instance("UWF_Volume", "C:").unwrap();
    match volume {
        WmiInstance::Volume(v) => {
            assert_eq!(v.drive_letter, "C:");
            assert!(v.is_protected);
        }
        _ => panic!("Expected WmiInstance::Volume"),
    }

    // Non-existent volume lookup
    let err = dispatcher.get_instance("UWF_Volume", "Z:").unwrap_err();
    assert_eq!(err, WBEM_E_NOT_FOUND);
}

#[test]
fn test_wmi_exec_method_filter_protection_and_thaw() {
    let (dispatcher, backend) = setup_test_dispatcher();
    let empty_params = HashMap::new();

    // Disable protection
    let res = dispatcher
        .execute_method("UWF_Filter", "Disable", &empty_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert!(!*backend.is_next_boot_protected.read().unwrap());

    // Enable protection
    let res = dispatcher
        .execute_method("UWF_Filter", "Enable", &empty_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert!(*backend.is_next_boot_protected.read().unwrap());

    // Set thaw reboots = 3
    let mut thaw_params = HashMap::new();
    thaw_params.insert(String::from("RebootCount"), WmiValue::Uint32(3));
    let res = dispatcher
        .execute_method("UWF_Filter", "SetThawReboots", &thaw_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert_eq!(*backend.thaw_reboots_remaining.read().unwrap(), 3);
    assert!(!*backend.is_next_boot_protected.read().unwrap());

    // Invalid parameter for SetThawReboots
    let mut invalid_params = HashMap::new();
    invalid_params.insert(
        String::from("RebootCount"),
        WmiValue::String(String::from("invalid")),
    );
    let err = dispatcher
        .execute_method("UWF_Filter", "SetThawReboots", &invalid_params)
        .unwrap_err();
    assert_eq!(err, WBEM_E_INVALID_PARAMETER);
}

#[test]
fn test_wmi_exec_method_volume_exclusions_and_commit() {
    let (dispatcher, backend) = setup_test_dispatcher();

    // Add exclusion
    let mut add_params = HashMap::new();
    add_params.insert(
        String::from("FileName"),
        WmiValue::String(String::from(r"C:\TestFolder\logs")),
    );
    let res = dispatcher
        .execute_method("UWF_Volume", "AddExclusion", &add_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert!(backend
        .exclusions
        .read()
        .unwrap()
        .contains(r"C:\TestFolder\logs"));

    // Commit file
    let mut commit_params = HashMap::new();
    commit_params.insert(
        String::from("FileFullPath"),
        WmiValue::String(String::from(r"C:\Windows\System32\drivers\etc\hosts")),
    );
    let res = dispatcher
        .execute_method("UWF_Volume", "CommitFile", &commit_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);

    // Remove exclusion
    let res = dispatcher
        .execute_method("UWF_Volume", "RemoveExclusion", &add_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert!(!backend
        .exclusions
        .read()
        .unwrap()
        .contains(r"C:\TestFolder\logs"));
}

#[test]
fn test_wmi_exec_method_overlay_thresholds() {
    let (dispatcher, backend) = setup_test_dispatcher();

    let mut warn_params = HashMap::new();
    warn_params.insert(String::from("Percentage"), WmiValue::Uint32(85));
    let res = dispatcher
        .execute_method("UWF_Overlay", "SetWarningThreshold", &warn_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert_eq!(
        backend.overlay_telemetry.read().unwrap().warning_threshold_percent,
        85
    );

    let mut crit_params = HashMap::new();
    crit_params.insert(String::from("Percentage"), WmiValue::Uint32(95));
    let res = dispatcher
        .execute_method("UWF_Overlay", "SetCriticalThreshold", &crit_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert_eq!(
        backend.overlay_telemetry.read().unwrap().critical_threshold_percent,
        95
    );
}

#[test]
fn test_wmi_exec_method_invalid_method() {
    let (dispatcher, _backend) = setup_test_dispatcher();
    let empty_params = HashMap::new();

    let err = dispatcher
        .execute_method("UWF_Filter", "NonExistentMethod", &empty_params)
        .unwrap_err();
    assert_eq!(err, WBEM_E_INVALID_METHOD);
}
