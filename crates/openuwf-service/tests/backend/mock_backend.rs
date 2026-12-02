//! Mock Write Filter Backend Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use openuwf_protocol::OuwfError;
use openuwf_service::backend::{MockWriteFilterBackend, WriteFilterBackend};

#[test]
fn test_mock_backend_initial_state() {
    let backend = MockWriteFilterBackend::default();
    let status = backend.get_status().expect("get_status must succeed");

    assert!(status.is_currently_protected);
    assert!(status.is_next_boot_protected);
    assert_eq!(status.thaw_reboots_remaining, 0);
    assert_eq!(status.volumes.len(), 1);
    assert_eq!(status.volumes[0].drive_letter, 'C');
    assert!(status.volumes[0].is_protected);
}

#[test]
fn test_mock_backend_set_protection() {
    let backend = MockWriteFilterBackend::default();

    // Next boot disable (immediate false)
    backend.set_protection(false, false).unwrap();
    let status = backend.get_status().unwrap();
    assert!(status.is_currently_protected);
    assert!(!status.is_next_boot_protected);

    // Immediate disable
    backend.set_protection(false, true).unwrap();
    let status = backend.get_status().unwrap();
    assert!(!status.is_currently_protected);
    assert!(!status.is_next_boot_protected);
}

#[test]
fn test_mock_backend_thaw_reboots() {
    let backend = MockWriteFilterBackend::default();

    backend.thaw_for_reboots(3).unwrap();
    let status = backend.get_status().unwrap();
    assert_eq!(status.thaw_reboots_remaining, 3);
    assert!(!status.is_next_boot_protected);

    backend.thaw_for_reboots(0).unwrap();
    let status = backend.get_status().unwrap();
    assert_eq!(status.thaw_reboots_remaining, 0);
    assert!(status.is_next_boot_protected);
}

#[test]
fn test_mock_backend_volume_management() {
    let backend = MockWriteFilterBackend::default();

    // Add and protect volume D:
    backend.protect_volume('D').unwrap();
    let status = backend.get_status().unwrap();
    assert_eq!(status.volumes.len(), 2);

    // Unprotect volume C:
    backend.unprotect_volume('C').unwrap();
    let status = backend.get_status().unwrap();
    let vol_c = status
        .volumes
        .iter()
        .find(|v| v.drive_letter == 'C')
        .unwrap();
    assert!(!vol_c.is_protected);
}

#[test]
fn test_mock_backend_exclusions() {
    let backend = MockWriteFilterBackend::default();

    backend.add_exclusion(r"C:\TestFolder").unwrap();
    assert!(backend
        .exclusions
        .read()
        .unwrap()
        .contains(r"C:\TestFolder"));

    backend.remove_exclusion(r"C:\TestFolder").unwrap();
    assert!(!backend
        .exclusions
        .read()
        .unwrap()
        .contains(r"C:\TestFolder"));
}

#[test]
fn test_mock_backend_invalid_drive_fails_closed() {
    let backend = MockWriteFilterBackend::default();
    assert!(matches!(
        backend.protect_volume('1'),
        Err(OuwfError::InvalidVolume('1'))
    ));
}

#[test]
fn test_mock_backend_poisoned_rwlock_fails_closed() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    let backend_clone = Arc::clone(&backend);
    let _ = std::thread::spawn(move || {
        let _guard = backend_clone.protected_volumes.write().unwrap();
        panic!("intentional poison for RwLock test");
    })
    .join();
    assert!(backend.get_status().is_err());
}
