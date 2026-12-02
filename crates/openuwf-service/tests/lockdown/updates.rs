//! System Update Containment Engine Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::UpdatePolicy;
use openuwf_service::lockdown::{
    UpdateContainmentEngine, WindowsUpdateController, SERVICE_BITS, SERVICE_DOSVC, SERVICE_USOSVC,
    SERVICE_WAASMEDICSVC, SERVICE_WUAUSERV, TASK_UPDATE_ORCHESTRATOR, TASK_WAASMEDIC,
    VAL_AU_OPTIONS, VAL_NO_AUTO_REBOOT_WITH_USERS, VAL_NO_AUTO_UPDATE,
};

#[test]
fn test_update_controller_default_state() {
    let controller = WindowsUpdateController::new();
    let status = controller.status();

    assert!(!status.active);
    assert!(!status.windows_update_blocked);
    assert!(!status.bits_paused);
    assert!(!status.delivery_optimization_blocked);
    assert!(!status.reboot_notifications_suppressed);
    assert!(status.suspended_services.is_empty());
    assert!(status.active_registry_overrides.is_empty());
}

#[test]
fn test_update_controller_apply_and_clear_lifecycle() {
    let mut controller = WindowsUpdateController::new();
    let policy = UpdatePolicy {
        block_windows_update: true,
        pause_bits_service: true,
        block_delivery_optimization: true,
        suppress_reboot_notifications: true,
    };

    let apply_res = controller.apply_policy(&policy);
    assert!(apply_res.is_ok());

    let status = controller.status();
    assert!(status.active);
    assert!(status.windows_update_blocked);
    assert!(status.bits_paused);
    assert!(status.delivery_optimization_blocked);
    assert!(status.reboot_notifications_suppressed);

    // Verify services marked for suspension
    assert!(status
        .suspended_services
        .contains(&SERVICE_WUAUSERV.to_string()));
    assert!(status
        .suspended_services
        .contains(&SERVICE_USOSVC.to_string()));
    assert!(status
        .suspended_services
        .contains(&SERVICE_BITS.to_string()));
    assert!(status
        .suspended_services
        .contains(&SERVICE_DOSVC.to_string()));

    // Verify registry overrides
    let reg_keys: Vec<&str> = status
        .active_registry_overrides
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert!(reg_keys.contains(&VAL_NO_AUTO_UPDATE));
    assert!(reg_keys.contains(&VAL_AU_OPTIONS));
    assert!(reg_keys.contains(&VAL_NO_AUTO_REBOOT_WITH_USERS));

    // Clear policy
    let clear_res = controller.clear_policy();
    assert!(clear_res.is_ok());

    let status_cleared = controller.status();
    assert!(!status_cleared.active);
    assert!(status_cleared.suspended_services.is_empty());
    assert!(status_cleared.active_registry_overrides.is_empty());
}

#[test]
fn test_update_controller_selective_policy() {
    let mut controller = WindowsUpdateController::new();
    let policy = UpdatePolicy {
        block_windows_update: true,
        pause_bits_service: false,
        block_delivery_optimization: false,
        suppress_reboot_notifications: false,
    };

    controller.apply_policy(&policy).unwrap();
    let status = controller.status();

    assert!(status.windows_update_blocked);
    assert!(!status.bits_paused);
    assert!(!status.delivery_optimization_blocked);
    assert!(!status.reboot_notifications_suppressed);

    assert_eq!(status.suspended_services.len(), 2);
    assert!(status
        .suspended_services
        .contains(&SERVICE_WUAUSERV.to_string()));
    assert!(status
        .suspended_services
        .contains(&SERVICE_USOSVC.to_string()));
    assert!(status.active_registry_overrides.is_empty());
}

#[test]
fn test_update_home_sku_hardening_and_clear() {
    let mut ctrl = WindowsUpdateController::with_home_sku_hardening();
    ctrl.apply_policy(&UpdatePolicy {
        block_windows_update: true,
        pause_bits_service: true,
        block_delivery_optimization: true,
        suppress_reboot_notifications: true,
    })
    .unwrap();
    assert!(ctrl
        .status()
        .suspended_services
        .contains(&SERVICE_WAASMEDICSVC.to_string()));
    assert!(ctrl
        .status()
        .suppressed_tasks
        .contains(&TASK_UPDATE_ORCHESTRATOR.to_string()));
    assert!(ctrl
        .status()
        .suppressed_tasks
        .contains(&TASK_WAASMEDIC.to_string()));

    ctrl.clear_policy().unwrap();
    assert!(ctrl.status().suppressed_tasks.is_empty());
}
