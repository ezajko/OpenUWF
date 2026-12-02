//! DSM TRIM / UNMAP Overlay Reclamation & Swap Recycling Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::cache::{CacheLookup, OverlayCache};
use openuwf_driver::device::VolumeFilterExtension;
use openuwf_driver::dispatch::{
    dispatch_volume_trim, DispatchAction, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK};

use crate::common::{alloc_guard, make_overlay_config, make_swap_config};

#[test]
fn test_dispatch_volume_trim_reclaims_overlay_without_forwarding_when_frozen() {
    let _guard = alloc_guard();

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.configure_overlay(&make_overlay_config(
        2,
        BLOCK_SIZE as u64,
        (BLOCK_SIZE * 4) as u64,
    ));
    vol.configure_swap(&make_swap_config(1, 9000, 3, 4));

    vol.overlay_cache
        .write_block(1, &[0x11u8; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    vol.overlay_cache
        .write_block(2, &[0x22u8; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    vol.overlay_cache
        .write_block(20, &[0x33u8; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 3);

    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(0), 0),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0
        }
    );
    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(u64::MAX - 1), 8),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0
        }
    );

    assert!(vol.add_passthrough_extent(500, 16, 0));
    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(500), 8),
        DispatchAction::PassThrough
    );

    assert_eq!(
        dispatch_volume_trim(
            &mut vol,
            SectorLba(SECTORS_PER_BLOCK),
            SECTORS_PER_BLOCK * 2
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    let stats = vol.overlay_cache.stats(2);
    assert_eq!(stats.dirty_radix_nodes, 1);
    assert_eq!(stats.tier1_ram_used_bytes, 0);
    assert_eq!(stats.tier2_disk_used_bytes, BLOCK_SIZE as u64);

    vol.thaw(1);
    assert_eq!(
        dispatch_volume_trim(
            &mut vol,
            SectorLba(20 * SECTORS_PER_BLOCK),
            SECTORS_PER_BLOCK
        ),
        DispatchAction::PassThrough
    );
}

#[test]
fn test_tier2_swap_blocks_recycled_after_trim_and_commit() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::default();
    cache.configure(&make_overlay_config(1, 0, (BLOCK_SIZE * 2) as u64));
    cache.configure_swap(&make_swap_config(1, 4000, 2, 3));

    for cycle in 0..10u64 {
        let base_idx = cycle * 10;
        cache
            .write_block(base_idx, &[0xAA; BLOCK_SIZE], |_, _| Ok(()))
            .unwrap();
        cache
            .write_block(base_idx + 1, &[0xBB; BLOCK_SIZE], |_, _| Ok(()))
            .unwrap();
        assert_eq!(cache.reclaim_block_range(base_idx, base_idx + 1), 1);
        assert_eq!(
            cache
                .commit_block_range(base_idx + 1, base_idx + 2, |_, _| Ok(()), |_, _| Ok(()))
                .unwrap(),
            1
        );
        assert_eq!(cache.tier2_used_bytes(), 0);
    }
}

#[test]
fn test_trim_inward_4k_rounding_preserves_partial_boundary_blocks() {
    let _guard = alloc_guard();

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    for blk in 0..3u64 {
        vol.overlay_cache
            .write_block(blk, &[(0xA0 + blk as u8); BLOCK_SIZE], |_, _| Ok(()))
            .unwrap();
    }
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 3);

    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(1), 6),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 3);

    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(4), 16),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 2);
    let mut out = [0u8; BLOCK_SIZE];
    assert!(matches!(
        vol.overlay_cache
            .read_block(0, &mut out, |_, _| Ok(()))
            .unwrap(),
        CacheLookup::HitRam
    ));
    assert_eq!(out[0], 0xA0);
    assert!(matches!(
        vol.overlay_cache
            .read_block(1, &mut out, |_, _| Ok(()))
            .unwrap(),
        CacheLookup::Miss
    ));
    assert!(matches!(
        vol.overlay_cache
            .read_block(2, &mut out, |_, _| Ok(()))
            .unwrap(),
        CacheLookup::HitRam
    ));
    assert_eq!(out[0], 0xA2);

    assert_eq!(
        dispatch_volume_trim(
            &mut vol,
            SectorLba(2 * SECTORS_PER_BLOCK),
            SECTORS_PER_BLOCK
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 1);
}
