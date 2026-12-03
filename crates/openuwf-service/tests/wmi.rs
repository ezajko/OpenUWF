//! Decoupled WMI Provider Integration Tests (Spec 08 / ADR-011)
//!
//! Target: root\openuwf CIM compatibility verification
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "wmi/mof_parity.rs"]
mod mof_parity;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use openuwf_protocol::{LockdownProfile, OpenUwfConfig};
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};
use openuwf_service::lockdown::{
    DefaultWorkspaceManager, MockDesktopShell, MockEnvironmentGuard, MockNetworkEngine,
    MockPeripheralEngine, MockPreFlightChecker, MockProcessSentinel, MockUpdateEngine,
    StandardLockdownCoordinator,
};
use openuwf_service::wmi::{
    OpenUwfWmiDispatcher, WmiInstance, WmiValue, WBEM_E_FAILED, WBEM_E_INVALID_CLASS,
    WBEM_E_INVALID_METHOD, WBEM_E_INVALID_PARAMETER, WBEM_E_NOT_FOUND, WBEM_S_NO_ERROR,
};

use common::create_test_coordinator;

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
        backend
            .overlay_telemetry
            .read()
            .unwrap()
            .warning_threshold_percent,
        85
    );

    let mut crit_params = HashMap::new();
    crit_params.insert(String::from("Percentage"), WmiValue::Uint32(95));
    let res = dispatcher
        .execute_method("UWF_Overlay", "SetCriticalThreshold", &crit_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert_eq!(
        backend
            .overlay_telemetry
            .read()
            .unwrap()
            .critical_threshold_percent,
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

#[test]
fn test_wmi_lockdown_enumeration_and_methods() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    let coordinator = Arc::new(Mutex::new(create_test_coordinator()));
    let dispatcher = dispatcher.with_lockdown(coordinator);

    // 1. Enumerate initial state (UNLOCKED)
    let instances = dispatcher
        .enumerate_instances("OpenUWF_Lockdown")
        .expect("OpenUWF_Lockdown enumeration must succeed");
    assert_eq!(instances.len(), 1);
    match &instances[0] {
        WmiInstance::Lockdown(l) => {
            assert_eq!(l.id, "OpenUWF_Lockdown");
            assert_eq!(l.state, "UNLOCKED");
            assert_eq!(l.active_profile, "");
        }
        _ => panic!("Expected WmiInstance::Lockdown"),
    }

    // 2. CheckReadiness method
    let mut check_params = HashMap::new();
    check_params.insert(
        String::from("ProfilePayload"),
        WmiValue::String(String::from("exam-profile")),
    );
    let check_res = dispatcher
        .execute_method("OpenUWF_Lockdown", "CheckReadiness", &check_params)
        .expect("CheckReadiness must succeed");
    assert_eq!(check_res.return_value, WBEM_S_NO_ERROR);
    assert!(check_res.out_params.contains_key("ReportJson"));

    // 3. ApplyProfile method
    let mut apply_params = HashMap::new();
    apply_params.insert(
        String::from("ProfilePayload"),
        WmiValue::String(String::from("test-academic-profile")),
    );
    let apply_res = dispatcher
        .execute_method("OpenUWF_Lockdown", "ApplyProfile", &apply_params)
        .expect("ApplyProfile must succeed");
    assert_eq!(apply_res.return_value, WBEM_S_NO_ERROR);

    // Verify locked state
    let instances = dispatcher.enumerate_instances("OpenUWF_Lockdown").unwrap();
    match &instances[0] {
        WmiInstance::Lockdown(l) => {
            assert_eq!(l.state, "LOCKED");
            assert_eq!(l.active_profile, "test-academic-profile");
        }
        _ => panic!("Expected WmiInstance::Lockdown"),
    }

    // 4. ReleaseLockdown method
    let release_params = HashMap::new();
    let rel_res = dispatcher
        .execute_method("OpenUWF_Lockdown", "ReleaseLockdown", &release_params)
        .expect("ReleaseLockdown must succeed");
    assert_eq!(rel_res.return_value, WBEM_S_NO_ERROR);

    // Verify unlocked state
    let instances = dispatcher.enumerate_instances("OpenUWF_Lockdown").unwrap();
    match &instances[0] {
        WmiInstance::Lockdown(l) => {
            assert_eq!(l.state, "UNLOCKED");
        }
        _ => panic!("Expected WmiInstance::Lockdown"),
    }
}

#[test]
fn test_wmi_volume_composite_key_and_missing_drive_param() {
    let (dispatcher, _backend) = setup_test_dispatcher();

    // Composite key match
    let vol = dispatcher
        .get_instance("UWF_Volume", r#"CurrentSession=true,DriveLetter="C:""#)
        .unwrap();
    assert!(matches!(vol, WmiInstance::Volume(_)));

    // Mismatched CurrentSession must return WBEM_E_NOT_FOUND
    let err = dispatcher
        .get_instance("UWF_Volume", r#"CurrentSession=false,DriveLetter="C:""#)
        .unwrap_err();
    assert_eq!(err, WBEM_E_NOT_FOUND);

    // Protect without DriveLetter must return WBEM_E_INVALID_PARAMETER (not default to 'C')
    let err = dispatcher
        .execute_method("UWF_Volume", "Protect", &HashMap::new())
        .unwrap_err();
    assert_eq!(err, WBEM_E_INVALID_PARAMETER);
}

#[test]
fn test_wmi_filter_reset_settings_clears_exclusions_and_thresholds() {
    let (dispatcher, backend) = setup_test_dispatcher();

    backend.protect_volume('D').unwrap();
    backend.add_exclusion(r"C:\Temp\test.log").unwrap();
    backend.set_overlay_thresholds(60, 75).unwrap();

    let res = dispatcher
        .execute_method("UWF_Filter", "ResetSettings", &HashMap::new())
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert!(backend.get_exclusions().unwrap().is_empty());
    let telemetry = backend.get_overlay_telemetry().unwrap();
    assert_eq!(telemetry.warning_threshold_percent, 80);
    assert_eq!(telemetry.critical_threshold_percent, 92);
    let status = backend.get_status().unwrap();
    assert!(status.volumes.iter().all(|v| !v.is_protected));
}

#[test]
fn test_wmi_commit_file_deletion_and_strict_volume_validation() {
    let (dispatcher, backend) = setup_test_dispatcher();

    // Valid deletion commit records target path via backend
    let mut del_params = HashMap::new();
    del_params.insert(
        String::from("FileName"),
        WmiValue::String(String::from(r"C:\Temp\stale.bin")),
    );
    let res = dispatcher
        .execute_method("UWF_Volume", "CommitFileDeletion", &del_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    assert_eq!(
        backend.committed_deletions.read().unwrap().as_slice(),
        &[String::from(r"C:\Temp\stale.bin")]
    );

    // Missing FileName must fail with WBEM_E_INVALID_PARAMETER; empty FileName must fail backend check (WBEM_E_FAILED)
    assert_eq!(
        dispatcher
            .execute_method("UWF_Volume", "CommitFileDeletion", &HashMap::new())
            .unwrap_err(),
        WBEM_E_INVALID_PARAMETER
    );
    let mut empty_del = HashMap::new();
    empty_del.insert(String::from("FileName"), WmiValue::String(String::new()));
    assert_eq!(
        dispatcher
            .execute_method("UWF_Volume", "CommitFileDeletion", &empty_del)
            .unwrap_err(),
        WBEM_E_FAILED
    );

    // Non-boolean CurrentSession key must fail with WBEM_E_INVALID_PARAMETER
    assert_eq!(
        dispatcher
            .get_instance("UWF_Volume", r#"CurrentSession=maybe,DriveLetter="C:""#)
            .unwrap_err(),
        WBEM_E_INVALID_PARAMETER
    );

    // Multi-char or malformed DriveLetter must fail with WBEM_E_INVALID_PARAMETER
    for bad in ["CD", "C:extra", "1:"] {
        let mut bad_params = HashMap::new();
        bad_params.insert(
            String::from("DriveLetter"),
            WmiValue::String(bad.to_string()),
        );
        assert_eq!(
            dispatcher
                .execute_method("UWF_Volume", "Protect", &bad_params)
                .unwrap_err(),
            WBEM_E_INVALID_PARAMETER
        );
    }
}

#[test]
fn test_wmi_lockdown_fail_closed_and_payload_parsing() {
    // 1. Without coordinator attached, state-changing methods must fail closed (WBEM_E_FAILED)
    let (bare_dispatcher, _) = setup_test_dispatcher();
    let mut apply_params = HashMap::new();
    apply_params.insert(
        String::from("ProfilePayload"),
        WmiValue::String(String::from("exam-profile")),
    );
    assert_eq!(
        bare_dispatcher
            .execute_method("OpenUWF_Lockdown", "ApplyProfile", &apply_params)
            .unwrap_err(),
        WBEM_E_FAILED
    );
    assert_eq!(
        bare_dispatcher
            .execute_method("OpenUWF_Lockdown", "ReleaseLockdown", &HashMap::new())
            .unwrap_err(),
        WBEM_E_FAILED
    );
    let mut bg_params = HashMap::new();
    bg_params.insert(
        String::from("Secret"),
        WmiValue::String(String::from("emergency")),
    );
    assert_eq!(
        bare_dispatcher
            .execute_method("OpenUWF_Lockdown", "BreakGlass", &bg_params)
            .unwrap_err(),
        WBEM_E_FAILED
    );

    // 2. With coordinator attached, verify JSON parsing and malformed TOML/JSON rejection
    let coordinator = Arc::new(Mutex::new(StandardLockdownCoordinator::new(
        Box::new(MockNetworkEngine::default()),
        Box::new(MockPeripheralEngine::default()),
        Box::new(MockProcessSentinel::default()),
        Box::new(MockDesktopShell::default()),
        Box::new(MockEnvironmentGuard::default()),
        Box::new(DefaultWorkspaceManager::default()),
        Box::new(MockUpdateEngine::default()),
        Box::new(MockPreFlightChecker::default()),
    )));
    let (dispatcher, _) = setup_test_dispatcher();
    let dispatcher = dispatcher.with_lockdown(coordinator);

    for invalid_payload in ["", "   ", "{not valid json", "name = ["] {
        let mut p = HashMap::new();
        p.insert(
            String::from("ProfilePayload"),
            WmiValue::String(invalid_payload.to_string()),
        );
        assert_eq!(
            dispatcher
                .execute_method("OpenUWF_Lockdown", "ApplyProfile", &p)
                .unwrap_err(),
            WBEM_E_INVALID_PARAMETER
        );
    }

    let profile = LockdownProfile {
        name: String::from("json-profile"),
        ..Default::default()
    };
    let json_payload = serde_json::to_string(&profile).unwrap();
    let mut json_params = HashMap::new();
    json_params.insert(
        String::from("ProfilePayload"),
        WmiValue::String(json_payload),
    );
    let res = dispatcher
        .execute_method("OpenUWF_Lockdown", "ApplyProfile", &json_params)
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);
    let instances = dispatcher.enumerate_instances("OpenUWF_Lockdown").unwrap();
    match &instances[0] {
        WmiInstance::Lockdown(l) => {
            assert_eq!(l.state, "LOCKED");
            assert_eq!(l.active_profile, "json-profile");
        }
        _ => panic!("Expected WmiInstance::Lockdown"),
    }
}

#[test]
fn test_wmi_remaining_instances_and_invalid_threshold() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let wmi = OpenUwfWmiDispatcher::new(backend, OpenUwfConfig::default()).with_lockdown(coord);

    assert!(matches!(
        wmi.get_instance("UWF_Overlay", "UWF_Overlay"),
        Ok(WmiInstance::Overlay(_))
    ));
    assert!(matches!(
        wmi.get_instance("OpenUWF_Lockdown", "OpenUWF_Lockdown"),
        Ok(WmiInstance::Lockdown(_))
    ));
    assert!(wmi.get_instance("UnknownClass", "Id=\"1\"").is_err());

    let mut params = HashMap::new();
    params.insert(String::from("Percentage"), WmiValue::Uint32(101));
    assert!(wmi
        .execute_method("UWF_Overlay", "SetWarningThreshold", &params)
        .is_err());
}

#[test]
fn test_wmi_com_provider_handler_adapter_and_registration_contract() {
    use openuwf_win32::{WmiProviderHandler, WmiVariantValue, STATUS_NOT_SUPPORTED};

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let wmi =
        Arc::new(OpenUwfWmiDispatcher::new(backend, OpenUwfConfig::default()).with_lockdown(coord));
    let handler: Arc<dyn WmiProviderHandler> = wmi.clone();

    let filter_objs = handler.enumerate_instances("UWF_Filter").unwrap();
    assert_eq!(filter_objs.len(), 1);
    assert_eq!(filter_objs[0].class_name, "UWF_Filter");

    let vol_obj = handler
        .get_instance("UWF_Volume", r#"CurrentSession=true,DriveLetter="C:""#)
        .unwrap();
    assert_eq!(vol_obj.class_name, "UWF_Volume");

    let res = handler
        .execute_method(
            "UWF_Overlay",
            "SetWarningThreshold",
            &[(String::from("Percentage"), WmiVariantValue::U32(85))],
        )
        .unwrap();
    assert_eq!(res.return_value, WBEM_S_NO_ERROR);

    let overlay_obj = handler.get_instance("UWF_Overlay", "UWF_Overlay").unwrap();
    assert!(overlay_obj
        .properties
        .iter()
        .any(|(k, v)| k == "WarningThresholdPercent" && *v == WmiVariantValue::U32(85)));

    #[cfg(not(windows))]
    {
        let reg_err = openuwf_service::wmi::register_win32_provider(
            wmi,
            &openuwf_protocol::ServiceConfig::default(),
        )
        .unwrap_err();
        assert_eq!(
            reg_err,
            openuwf_protocol::OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            }
        );
    }
}
