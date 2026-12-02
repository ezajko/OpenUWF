//! Power Management IRP Suppression Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::device::{ProtectionState, VolumeFilterExtension};
use openuwf_driver::dispatch::{
    dispatch_volume_filter, dispatch_volume_power, should_suppress_power_irp, DispatchAction,
    IrpMajorFunction, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE, STATUS_NOT_SUPPORTED,
};
use openuwf_driver::radix::SectorLba;

#[test]
fn test_power_irp_only_blocks_hibernate_when_frozen() {
    assert!(should_suppress_power_irp(
        ProtectionState::Frozen,
        IRP_MN_SET_POWER,
        POWER_SYSTEM_HIBERNATE
    ));
    assert!(!should_suppress_power_irp(
        ProtectionState::Frozen,
        IRP_MN_SET_POWER,
        3
    ));
    assert!(!should_suppress_power_irp(
        ProtectionState::Frozen,
        0x03,
        POWER_SYSTEM_HIBERNATE
    ));
    assert!(!should_suppress_power_irp(
        ProtectionState::Thawed,
        IRP_MN_SET_POWER,
        POWER_SYSTEM_HIBERNATE
    ));
}

#[test]
fn test_volume_power_dispatch_blocks_only_set_hibernate() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE),
        DispatchAction::Complete {
            status: STATUS_NOT_SUPPORTED,
            information: 0,
        }
    );
    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, 3),
        DispatchAction::PassThrough
    );
    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, 6),
        DispatchAction::PassThrough
    );
    assert_eq!(
        dispatch_volume_power(&vol, 0x03, POWER_SYSTEM_HIBERNATE),
        DispatchAction::PassThrough
    );

    let mut dummy = [];
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Power,
            SectorLba(0),
            0,
            &mut dummy,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::PassThrough
    );

    vol.thaw(1);
    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE),
        DispatchAction::PassThrough
    );
}
