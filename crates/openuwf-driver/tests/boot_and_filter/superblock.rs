//! Boot Superblock Lifecycle & Volume Thaw/Arm State Synchronization Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::{ControlDeviceExtension, ProtectionState, VolumeFilterExtension};
use openuwf_protocol::ioctl::OuwfBootSuperblock;

fn make_sb(is_active: u32, thaw_reboots_remaining: u32) -> OuwfBootSuperblock {
    let mut sb = OuwfBootSuperblock {
        is_active,
        thaw_reboots_remaining,
        ..Default::default()
    };
    sb.update_checksum();
    sb
}

#[test]
fn test_boot_superblock_countdown_across_reboots() {
    let mut fido = VolumeFilterExtension::new(2, core::ptr::null_mut());
    fido.load_superblock(make_sb(0, 2));
    assert_eq!(fido.state, ProtectionState::Thawed);

    let armed_1 = fido.transition_boot();
    assert!(!armed_1);
    assert_eq!(fido.state, ProtectionState::Thawed);
    assert_eq!(fido.thaw_reboots_remaining, 1);

    let armed_2 = fido.transition_boot();
    assert!(armed_2);
    assert_eq!(fido.state, ProtectionState::Frozen);
    assert_eq!(fido.thaw_reboots_remaining, 0);

    let armed_3 = fido.transition_boot();
    assert!(armed_3);
    assert_eq!(fido.state, ProtectionState::Frozen);
}

#[test]
fn test_cdo_superblock_sync_volume_index_bounds() {
    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));
    cdo.register_volume(VolumeFilterExtension::new(35, core::ptr::null_mut()));

    let reply = cdo.update_superblock(&make_sb(0, 2));
    assert_eq!(reply.status_code, 0);

    let status = cdo.get_status();
    assert_eq!(status.is_active, 0);
    assert_eq!(status.thaw_reboots_remaining, 2);
}

#[test]
fn test_update_superblock_permanent_thaw_vs_last_reboot() {
    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));

    assert_eq!(cdo.update_superblock(&make_sb(1, 0)).status_code, 0);
    assert!(cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 0)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 1)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 2)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);
}
