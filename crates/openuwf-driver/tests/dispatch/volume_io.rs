//! Volume Filter Read/Write Merging, Concurrent Shared Reads & Bounds Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use core::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use openuwf_driver::cache::{CacheError, OverlayCache};
use openuwf_driver::device::VolumeFilterExtension;
use openuwf_driver::dispatch::{
    dispatch_volume_filter, dispatch_volume_read, DispatchAction, IrpMajorFunction,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_IO_DEVICE_ERROR, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};

use crate::common::make_swap_config;

#[test]
fn test_dispatch_multi_sector_unaligned_dirty_read_merge() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    let mut base_disk = vec![0x11u8; BLOCK_SIZE * 4];
    base_disk[BLOCK_SIZE..BLOCK_SIZE * 2].fill(0x22);

    let mut write_buf = vec![0x99u8; SECTOR_SIZE * 2];
    let w_act = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Write,
        SectorLba(9),
        2,
        &mut write_buf,
        |block_idx, out| {
            let start = (block_idx as usize) * BLOCK_SIZE;
            out.copy_from_slice(&base_disk[start..start + BLOCK_SIZE]);
            Ok(())
        },
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert!(matches!(
        w_act,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            ..
        }
    ));

    let mut read_buf = vec![0u8; SECTOR_SIZE * 6];
    let r_act = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Read,
        SectorLba(6),
        6,
        &mut read_buf,
        |block_idx, out| {
            let start = (block_idx as usize) * BLOCK_SIZE;
            out.copy_from_slice(&base_disk[start..start + BLOCK_SIZE]);
            Ok(())
        },
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        r_act,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: SECTOR_SIZE * 6,
        }
    );
    assert!(read_buf[0..SECTOR_SIZE * 2].iter().all(|&b| b == 0x11));
    assert!(read_buf[SECTOR_SIZE * 2..SECTOR_SIZE * 3]
        .iter()
        .all(|&b| b == 0x22));
    assert!(read_buf[SECTOR_SIZE * 3..SECTOR_SIZE * 5]
        .iter()
        .all(|&b| b == 0x99));
    assert!(read_buf[SECTOR_SIZE * 5..SECTOR_SIZE * 6]
        .iter()
        .all(|&b| b == 0x22));
}

#[test]
fn test_cross_region_bitmap_read_and_partial_passthrough_overlap() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());

    let mut dirty_data = [0xCCu8; BLOCK_SIZE];
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(256 * SECTORS_PER_BLOCK),
            SECTORS_PER_BLOCK,
            &mut dirty_data,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE
        }
    );

    let mut span_buf = vec![0u8; BLOCK_SIZE * 2];
    let act = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Read,
        SectorLba(255 * SECTORS_PER_BLOCK),
        SECTORS_PER_BLOCK * 2,
        &mut span_buf,
        |block_idx, out| {
            assert_eq!(block_idx, 255);
            out.fill(0x55);
            Ok(())
        },
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        act,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE * 2
        }
    );
    assert!(span_buf[..BLOCK_SIZE].iter().all(|&b| b == 0x55));
    assert!(span_buf[BLOCK_SIZE..].iter().all(|&b| b == 0xCC));

    assert!(vol.add_passthrough_extent(80, 16, 0));
    assert!(!vol.is_passthrough_range(76, 8));
    assert!(vol.is_passthrough_range(80, 16));
    let mut partial_buf = vec![0x77u8; BLOCK_SIZE];
    let prev_redir = vol.redirected_write_ops;
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(76),
            8,
            &mut partial_buf,
            |_, out| {
                out.fill(0x11);
                Ok(())
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE
        }
    );
    assert_eq!(vol.redirected_write_ops, prev_redir + 1);
}

#[test]
fn test_volume_write_bounds_empty_and_information_reporting() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    let mut empty_buf = [];
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(0),
            0,
            &mut empty_buf,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        }
    );

    let mut short_buf = [0xAAu8; SECTOR_SIZE];
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(0),
            8,
            &mut short_buf,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0,
        }
    );
    assert_eq!(
        vol.overlay_cache.write_sectors(
            SectorLba(0),
            8,
            &short_buf,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(())
        ),
        Err(CacheError::BufferTooSmall {
            required: 8 * SECTOR_SIZE,
            provided: SECTOR_SIZE,
        })
    );

    let mut oversized_buf = [0x5Au8; 4096];
    assert_eq!(
        dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(16),
            2,
            &mut oversized_buf,
            |_, b| {
                b.fill(0x11);
                Ok(())
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 2 * SECTOR_SIZE,
        }
    );
}

#[test]
fn test_concurrent_shared_volume_reads_without_mut() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();
    for blk in 0..8u64 {
        let pattern = [(0xA0 + blk as u8); BLOCK_SIZE];
        vol.overlay_cache
            .write_block(blk, &pattern, |_, _| Ok(()))
            .unwrap();
    }

    let shared_vol = Arc::new(vol);
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let v = shared_vol.clone();
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; BLOCK_SIZE];
            for iter in 0..50u64 {
                let target_blk = (tid + iter) % 16;
                let action = dispatch_volume_read(
                    &v,
                    SectorLba(target_blk * 8),
                    8,
                    &mut buf,
                    |_, b| {
                        b.fill(0x22);
                        Ok(())
                    },
                    |_, _| Ok(()),
                );
                if target_blk < 8 {
                    assert_eq!(
                        action,
                        DispatchAction::Complete {
                            status: STATUS_SUCCESS,
                            information: BLOCK_SIZE,
                        }
                    );
                    assert_eq!(buf, [(0xA0 + target_blk as u8); BLOCK_SIZE]);
                } else {
                    assert_eq!(action, DispatchAction::PassThrough);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(shared_vol.total_read_ops.load(Ordering::Relaxed), 200);
    assert!(shared_vol.overlay_cache.cache_hits() > 0);
}

#[test]
fn test_tier2_read_error_propagates_io_device_error() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();
    vol.overlay_cache = OverlayCache::new(0, 8192, 80, 92);
    vol.overlay_cache
        .configure_swap(&make_swap_config(0, 9000, 2, 2));
    vol.overlay_cache
        .write_block(0, &[0x77; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();

    let mut read_buf = [0u8; BLOCK_SIZE];
    let action = dispatch_volume_filter(
        &mut vol,
        IrpMajorFunction::Read,
        SectorLba(0),
        8,
        &mut read_buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Err(CacheError::DiskIoFailed),
    );
    assert!(matches!(
        action,
        DispatchAction::Complete {
            status: STATUS_IO_DEVICE_ERROR,
            information: 0
        }
    ));
}
