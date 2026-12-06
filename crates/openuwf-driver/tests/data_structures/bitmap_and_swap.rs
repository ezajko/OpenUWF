//! Dirty Region Bitmap, Swap Extent Table & Sector Extent Arithmetic Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::cache::{CacheError, SwapExtentTable};
use openuwf_driver::device::VolumeFilterExtension;
use openuwf_driver::dispatch::{dispatch_volume_filter, DispatchAction, IrpMajorFunction};
use openuwf_driver::radix::{
    calculate_block_extents, SectorLba, BLOCK_SIZE, MAX_EXTENT_SECTORS, SECTORS_PER_BLOCK,
    SECTOR_SIZE,
};
use openuwf_driver::sharded_map::DirtyRegionBitmap;
use openuwf_protocol::ioctl::OuwfSwapExtentDescriptor;

use crate::common::alloc_guard;

#[test]
fn test_calculate_block_extents_unaligned_and_empty() {
    assert!(calculate_block_extents(SectorLba(10), 0).is_empty());

    let exts = calculate_block_extents(SectorLba(7), 17);
    assert_eq!(exts.len(), 3);
    assert_eq!(exts[0].block_index, 0);
    assert_eq!(exts[0].block_offset, 3584);
    assert_eq!(exts[0].length, 512);
    assert_eq!(exts[1].block_index, 1);
    assert_eq!(exts[1].block_offset, 0);
    assert_eq!(exts[1].length, 4096);
    assert_eq!(exts[2].block_index, 2);
    assert_eq!(exts[2].length, 4096);
}

#[test]
fn test_calculate_block_extents_overflow_returns_empty() {
    assert!(calculate_block_extents(SectorLba(u64::MAX / 512), 100).is_empty());
    assert!(calculate_block_extents(SectorLba(0), u64::MAX).is_empty());
    assert!(calculate_block_extents(SectorLba(0), u64::MAX / 512).is_empty());
    assert!(calculate_block_extents(SectorLba(0), 1u64 << 40).is_empty());
    assert!(calculate_block_extents(SectorLba(0), MAX_EXTENT_SECTORS + 1).is_empty());

    let max_exts = calculate_block_extents(SectorLba(0), MAX_EXTENT_SECTORS);
    assert_eq!(max_exts.len(), (MAX_EXTENT_SECTORS as usize * 512) / 4096);
}

#[test]
fn test_sector_lba_overflow_protection() {
    assert_eq!(
        SectorLba(17).checked_to_byte_offset(),
        Some(17 * SECTOR_SIZE as u64)
    );
    assert_eq!(SectorLba(u64::MAX).checked_to_byte_offset(), None);
    assert_eq!(
        SectorLba((u64::MAX / SECTOR_SIZE as u64) + 1).checked_to_byte_offset(),
        None
    );
    assert_eq!(SectorLba(u64::MAX).to_byte_offset(), u64::MAX);
    assert!(calculate_block_extents(SectorLba(u64::MAX), 8).is_empty());
    assert!(calculate_block_extents(SectorLba((u64::MAX / SECTOR_SIZE as u64) - 2), 8).is_empty());
}

#[test]
fn test_swap_extent_table_multi_extent_and_reset() {
    let mut table = SwapExtentTable::new();
    assert_eq!(table.superblock_physical_lba(), None);

    let exts = [
        OuwfSwapExtentDescriptor {
            virtual_block_start: 0,
            physical_lba: 1000,
            block_count: 2,
        },
        OuwfSwapExtentDescriptor {
            virtual_block_start: 2,
            physical_lba: 5000,
            block_count: 2,
        },
    ];
    table.configure(&exts, 4 * BLOCK_SIZE as u64);
    assert_eq!(table.superblock_physical_lba(), Some(1000));

    assert_eq!(table.allocate_block().unwrap(), 1008);
    assert_eq!(table.allocate_block().unwrap(), 5000);
    assert_eq!(table.allocate_block().unwrap(), 5008);
    assert_eq!(
        table.allocate_block().unwrap_err(),
        CacheError::Tier2Exhausted
    );

    table.reset();
    assert_eq!(table.allocate_block().unwrap(), 1008);
}

#[test]
fn test_swap_extent_table_ab_reserved_slots_across_fragmented_extents() {
    let mut table = openuwf_driver::SwapExtentTable::new();
    let exts = [
        openuwf_protocol::ioctl::OuwfSwapExtentDescriptor {
            virtual_block_start: 0,
            physical_lba: 2000,
            block_count: 1,
        },
        openuwf_protocol::ioctl::OuwfSwapExtentDescriptor {
            virtual_block_start: 1,
            physical_lba: 9000,
            block_count: 2,
        },
    ];
    table.configure_with_reserved_blocks(
        &exts,
        3 * BLOCK_SIZE as u64,
        openuwf_driver::AB_SUPERBLOCK_RESERVED_BLOCKS,
    );
    assert_eq!(table.ab_superblock_physical_lbas(), Some((2000, 9000)));
    // Data allocations start cleanly at virtual block 2 (LBA 9008), preserving both A & B slots.
    assert_eq!(table.allocate_block().unwrap(), 9008);
    assert_eq!(
        table.allocate_block().unwrap_err(),
        openuwf_driver::CacheError::Tier2Exhausted
    );
}

#[test]
fn test_dirty_region_bitmap_fast_path_aliasing_and_rollback() {
    let _guard = alloc_guard();

    let bitmap = DirtyRegionBitmap::new(4, 2);
    assert!(bitmap.is_range_clean(0, 15));
    bitmap.mark_block_dirty(9);
    assert!(!bitmap.is_range_clean(8, 11));
    assert!(bitmap.is_range_clean(0, 7));
    assert!(!bitmap.is_range_clean(0, 4 * 128));
    bitmap.clear();
    assert!(bitmap.is_range_clean(0, 15));

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    let mut buf = vec![0x5Au8; SECTOR_SIZE * 8];
    let read_clean = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Read,
        SectorLba(0),
        8,
        &mut buf,
        |_, _| panic!("base_fetcher should not be called on clean fast-path"),
        |_, _| Ok(()),
        |_, _| panic!("disk_reader should not be called on clean fast-path"),
    );
    assert_eq!(read_clean, DispatchAction::PassThrough);

    let write_act = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Write,
        SectorLba(512 * SECTORS_PER_BLOCK),
        SECTORS_PER_BLOCK,
        &mut buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        write_act,
        DispatchAction::Complete {
            status: 0,
            information: BLOCK_SIZE
        }
    );
    assert!(vol.overlay_cache.is_block_range_clean(0, 255));
    assert!(!vol.overlay_cache.is_block_range_clean(512, 512));

    let mut read_back = vec![0u8; BLOCK_SIZE];
    let hit = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Read,
        SectorLba(512 * SECTORS_PER_BLOCK),
        SECTORS_PER_BLOCK,
        &mut read_back,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        hit,
        DispatchAction::Complete {
            status: 0,
            information: BLOCK_SIZE
        }
    );
    assert_eq!(read_back, buf);

    vol.rollback();
    assert!(vol.overlay_cache.is_block_range_clean(512, 512));
}
