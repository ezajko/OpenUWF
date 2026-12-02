//! Tier 1 RAM Lookaside Overlay Lifecycle & Saturation Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::Ordering;

use openuwf_driver::dispatch::{
    dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_DISK_FULL, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, ALLOCATED_NONPAGED_BYTES, BLOCK_SIZE, SECTOR_SIZE};
use openuwf_driver::{ControlDeviceExtension, VolumeFilterExtension};

use crate::common::{alloc_guard, make_overlay_config, MockStorage};

#[test]
fn test_end_to_end_ram_overlay_lifecycle_and_instant_rollback() {
    let _guard = alloc_guard();
    let initial_allocated = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);

    let disk = MockStorage::with_fill(0x00);
    let pristine_sector = [0x5A; SECTOR_SIZE];
    for lba in 0..64 {
        disk.write_sector(lba, &pristine_sector);
    }

    let mut cdo = ControlDeviceExtension::new();
    let mut fido = VolumeFilterExtension::new(3, core::ptr::null_mut());
    fido.overlay_cache
        .configure(&make_overlay_config(1, 64 * 1024 * 1024, 0));

    let mut write_payload = vec![0xCCu8; 16 * SECTOR_SIZE];
    let write_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        16,
        &mut write_payload,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );

    assert_eq!(
        write_action,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 16 * SECTOR_SIZE,
        }
    );
    assert_eq!(fido.redirected_write_ops, 1);
    assert_eq!(fido.overlay_cache.used_bytes(), 2 * BLOCK_SIZE as u64);

    let mut read_buf = [0u8; BLOCK_SIZE];
    let read_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(8),
        8,
        &mut read_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );
    assert_eq!(
        read_action,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf, [0xCCu8; BLOCK_SIZE]);

    let mut clean_read_buf = [0u8; BLOCK_SIZE];
    let clean_read_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(0),
        8,
        &mut clean_read_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );
    assert_eq!(clean_read_action, DispatchAction::PassThrough);

    cdo.register_volume(fido);
    let status = cdo.get_status();
    assert_eq!(status.is_active, 1);
    assert_eq!(status.protected_volume_mask, 1 << 3);
    assert_eq!(status.redirected_write_ops, 1);

    let stats = cdo.get_overlay_stats();
    assert_eq!(stats.tier1_ram_used_bytes, 2 * BLOCK_SIZE as u64);
    assert_eq!(stats.dirty_radix_nodes, 2);

    cdo.volumes[0].rollback();
    assert_eq!(cdo.volumes[0].overlay_cache.used_bytes(), 0);

    let mut post_rollback_buf = [0u8; BLOCK_SIZE];
    let post_rollback_read = dispatch_volume_filter(
        &mut cdo.volumes[0],
        IrpMajorFunction::Read,
        SectorLba(8),
        8,
        &mut post_rollback_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );
    assert_eq!(post_rollback_read, DispatchAction::PassThrough);

    drop(cdo);
    let final_allocated = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
    assert_eq!(
        initial_allocated, final_allocated,
        "All non-paged pool memory must be reclaimed on unload"
    );
}

#[test]
fn test_ram_overlay_saturation_defense() {
    let _guard = alloc_guard();

    let mut fido = VolumeFilterExtension::new(1, core::ptr::null_mut());
    fido.overlay_cache
        .configure(&make_overlay_config(1, (2 * BLOCK_SIZE) as u64, 0));

    let mut buf = [0x77u8; BLOCK_SIZE];

    let a1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(0),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );

    let a2 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a2,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );

    let a3 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(16),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a3,
        DispatchAction::Complete {
            status: STATUS_DISK_FULL,
            information: 0,
        }
    );
    assert_eq!(fido.overlay_cache.stats(1).overflow_drop_count, 1);
}
