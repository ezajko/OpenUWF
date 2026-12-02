//! Tier 1 -> Tier 2 Disk Swap Spillover, Rollback & Oracle Stress Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::cell::RefCell;
use std::collections::HashMap;

use openuwf_driver::cache::{CacheError, CacheLookup, OverlayCache, OverlayThresholdState};
use openuwf_driver::dispatch::{
    dispatch_volume_filter, dispatch_volume_power, DispatchAction, IrpMajorFunction,
    IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTOR_SIZE};
use openuwf_driver::VolumeFilterExtension;

use crate::common::{alloc_guard, make_overlay_config, make_swap_config, MockStorage};

#[test]
fn test_hybrid_overlay_spillover_and_hibernation_suppression() {
    let _guard = alloc_guard();
    let hw = MockStorage::with_fill(0xAA);
    let mut fido = VolumeFilterExtension::new(2, core::ptr::null_mut());

    fido.overlay_cache
        .configure(&make_overlay_config(2, 4096, 65536));
    fido.configure_swap(&make_swap_config(0, 500_000, 16, 16));

    let mut payload_0 = [0x11u8; BLOCK_SIZE];
    let action_0 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(0),
        8,
        &mut payload_0,
        |idx, buf| hw.read_4k_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        action_0,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(fido.overlay_cache.tier1_used_bytes(), 4096);
    assert_eq!(fido.overlay_cache.tier2_used_bytes(), 0);

    let mut payload_1 = [0x22u8; BLOCK_SIZE];
    let action_1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        8,
        &mut payload_1,
        |idx, buf| hw.read_4k_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        action_1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(fido.overlay_cache.tier1_used_bytes(), 4096);
    assert_eq!(fido.overlay_cache.tier2_used_bytes(), 4096);
    assert!(hw.swap_blocks.borrow().contains_key(&500_008));
    assert_eq!(hw.swap_blocks.borrow().get(&500_008).unwrap(), &payload_1);

    let mut read_buf_0 = [0u8; BLOCK_SIZE];
    let r_act_0 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(0),
        8,
        &mut read_buf_0,
        |idx, buf| hw.read_4k_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        r_act_0,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf_0, payload_0);

    let mut read_buf_1 = [0u8; BLOCK_SIZE];
    let r_act_1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(8),
        8,
        &mut read_buf_1,
        |idx, buf| hw.read_4k_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        r_act_1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf_1, payload_1);

    let mut read_buf_clean = [0u8; BLOCK_SIZE];
    let r_act_clean = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(16),
        8,
        &mut read_buf_clean,
        |idx, buf| hw.read_4k_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(r_act_clean, DispatchAction::PassThrough);

    let power_act = dispatch_volume_power(&fido, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE);
    assert_eq!(
        power_act,
        DispatchAction::Complete {
            status: STATUS_NOT_SUPPORTED,
            information: 0,
        }
    );
    assert_eq!(
        dispatch_volume_power(&fido, IRP_MN_SET_POWER, 3),
        DispatchAction::PassThrough
    );

    fido.rollback();
    assert_eq!(fido.overlay_cache.used_bytes(), 0);
}

#[test]
fn test_overlay_cache_active_tier1_to_tier2_eviction_and_thresholds() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::new(4096, 8192, 50, 90);
    cache.configure_swap(&make_swap_config(0, 50_000, 3, 3));
    assert_eq!(cache.threshold_state(), OverlayThresholdState::Normal);

    let mut disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    let b0 = [0xAAu8; BLOCK_SIZE];
    cache.write_block(10, &b0, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.tier2_used_bytes(), 0);

    let evicted = cache
        .evict_tier1_block_to_tier2(|lba, data| {
            disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert!(evicted);
    assert_eq!(cache.tier1_used_bytes(), 0);
    assert_eq!(cache.tier2_used_bytes(), 4096);

    let b1 = [0xBBu8; BLOCK_SIZE];
    cache.write_block(11, &b1, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.threshold_state(), OverlayThresholdState::Warning);
}

#[test]
fn test_overlay_cache_overwrites_partial_tier2_and_empty_eviction() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::new(4096, 4096, 80, 92);
    cache.configure_swap(&make_swap_config(0, 10_000, 2, 2));
    assert!(!cache.evict_tier1_block_to_tier2(|_, _| Ok(())).unwrap());

    let b0 = [0xAAu8; BLOCK_SIZE];
    let b0_v2 = [0xBBu8; BLOCK_SIZE];
    cache.write_block(5, &b0, |_, _| Ok(())).unwrap();
    cache.write_block(5, &b0_v2, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);

    let disk: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> = RefCell::new(HashMap::new());
    let b1 = [0x11u8; BLOCK_SIZE];
    cache
        .write_block(6, &b1, |lba, data| {
            disk.borrow_mut().insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert_eq!(cache.tier2_used_bytes(), 4096);

    let err = cache
        .write_partial(
            6,
            4090,
            &[0u8; 10],
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        )
        .unwrap_err();
    assert_eq!(err, CacheError::InvalidExtent);

    cache
        .write_partial(
            6,
            4095,
            &[0x99],
            |_, _| panic!("base_fetcher should not run for cached Tier 2 block"),
            |lba, data| {
                disk.borrow_mut().insert(lba, *data);
                Ok(())
            },
            |lba, buf| {
                buf.copy_from_slice(disk.borrow().get(&lba).unwrap());
                Ok(())
            },
        )
        .unwrap();

    let mut verify = [0u8; BLOCK_SIZE];
    let lookup = cache
        .read_block(6, &mut verify, |lba, buf| {
            buf.copy_from_slice(disk.borrow().get(&lba).unwrap());
            Ok(())
        })
        .unwrap();
    assert!(matches!(lookup, CacheLookup::HitDisk { .. }));
    assert_eq!(verify[0], 0x11);
    assert_eq!(verify[4095], 0x99);
}

#[test]
fn test_overlay_cache_no_swap_leak_on_disk_error_and_partial_total_writes() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::new(4096, 8192, 80, 92);
    cache.configure_swap(&make_swap_config(0, 5000, 3, 3));

    let b = [0xAAu8; BLOCK_SIZE];
    cache.write_block(1, &b, |_, _| Ok(())).unwrap();

    let err = cache
        .write_block(2, &b, |_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(err, CacheError::DiskIoFailed);
    assert_eq!(cache.tier2_used_bytes(), 0);

    let mut written_lba = None;
    cache
        .write_block(2, &b, |lba, _| {
            written_lba = Some(lba);
            Ok(())
        })
        .unwrap();
    assert_eq!(written_lba, Some(5008));

    let evict_err = cache
        .evict_tier1_block_to_tier2(|_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(evict_err, CacheError::DiskIoFailed);
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.tier2_used_bytes(), 4096);

    let mut evict_lba = None;
    assert!(cache
        .evict_tier1_block_to_tier2(|lba, _| {
            evict_lba = Some(lba);
            Ok(())
        })
        .unwrap());
    assert_eq!(evict_lba, Some(5016));

    assert_eq!(
        cache
            .write_partial(
                10,
                usize::MAX,
                &[1, 2],
                |_, _| Ok(()),
                |_, _| Ok(()),
                |_, _| Ok(())
            )
            .unwrap_err(),
        CacheError::InvalidExtent
    );

    cache
        .write_partial(99, 0, &[0x55], |_, _| Ok(()), |_, _| Ok(()), |_, _| Ok(()))
        .unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
}

#[test]
fn test_recycled_tier2_lba_write_and_evict_failure_preserves_swap_table() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::default();
    cache.configure(&make_overlay_config(
        2,
        BLOCK_SIZE as u64,
        (BLOCK_SIZE * 2) as u64,
    ));
    cache.configure_swap(&make_swap_config(1, 6000, 2, 3));

    let mut swap_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    cache
        .write_block(1, &[0x11; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    cache
        .write_block(2, &[0x22; BLOCK_SIZE], |lba, data| {
            swap_disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();
    cache
        .write_block(3, &[0x33; BLOCK_SIZE], |lba, data| {
            swap_disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();

    assert_eq!(cache.reclaim_block_range(2, 3), 1);

    let err = cache
        .write_block(4, &[0x44; BLOCK_SIZE], |_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(err, CacheError::DiskIoFailed);

    let mut got_lba = None;
    cache
        .write_block(4, &[0x44; BLOCK_SIZE], |lba, data| {
            got_lba = Some(lba);
            swap_disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert_eq!(got_lba, Some(6000));

    let mut out3 = [0u8; BLOCK_SIZE];
    cache
        .read_block(3, &mut out3, |lba, dst| {
            *dst = *swap_disk.get(&lba).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out3[0], 0x33);

    assert_eq!(cache.reclaim_block_range(4, 5), 1);
    let evict_err = cache
        .evict_tier1_block_to_tier2(|_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(evict_err, CacheError::DiskIoFailed);
    let mut evicted_lba = None;
    assert!(cache
        .evict_tier1_block_to_tier2(|lba, data| {
            evicted_lba = Some(lba);
            swap_disk.insert(lba, *data);
            Ok(())
        })
        .unwrap());
    assert_eq!(evicted_lba, Some(6000));
}

#[test]
fn test_overlay_cache_tier2_partial_write_error_propagation() {
    let _guard = alloc_guard();

    let mut cache = OverlayCache::new(0, (2 * BLOCK_SIZE) as u64, 80, 92);
    cache.configure_swap(&make_swap_config(0, 5000, 2, 2));
    let tier2_disk: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> = RefCell::new(HashMap::new());
    cache
        .write_block(0, &[0x33u8; BLOCK_SIZE], |lba, buf| {
            tier2_disk.borrow_mut().insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    let err = cache.write_partial(
        0,
        0,
        &[0x77u8; 512],
        |_, _| Ok(()),
        |_lba, _buf| Err(CacheError::DiskIoFailed),
        |lba, buf| {
            *buf = *tier2_disk.borrow().get(&lba).unwrap();
            Ok(())
        },
    );
    assert_eq!(err, Err(CacheError::DiskIoFailed));
    cache
        .write_sectors(
            SectorLba(0),
            1,
            &[0x88u8; 512],
            |_, _| Ok(()),
            |lba, buf| {
                tier2_disk.borrow_mut().insert(lba, *buf);
                Ok(())
            },
            |lba, buf| {
                *buf = *tier2_disk.borrow().get(&lba).unwrap();
                Ok(())
            },
        )
        .unwrap();
    let borrowed = tier2_disk.borrow();
    let stored = borrowed.get(&5008).unwrap();
    assert_eq!(&stored[0..512], &[0x88u8; 512]);
    assert_eq!(&stored[512..BLOCK_SIZE], &[0x33u8; BLOCK_SIZE - 512]);
}

#[test]
fn test_stress_overlay_dispatch_against_flat_oracle() {
    let _guard = alloc_guard();

    let mut prng: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        prng
    };

    const TOTAL_BLOCKS: usize = 16;
    const TOTAL_SECTORS: u64 = (TOTAL_BLOCKS * 8) as u64;
    let base_disk = vec![0x3Au8; TOTAL_BLOCKS * BLOCK_SIZE];
    let mut oracle = base_disk.clone();

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();
    vol.overlay_cache =
        OverlayCache::new((4 * BLOCK_SIZE) as u64, (20 * BLOCK_SIZE) as u64, 80, 92);
    vol.overlay_cache
        .configure_swap(&make_swap_config(0, 50_000, 20, 20));

    let swap_storage: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> = RefCell::new(HashMap::new());

    for _ in 0..300 {
        let start_sec = next_u64() % TOTAL_SECTORS;
        let max_len = (TOTAL_SECTORS - start_sec).min(12);
        let sec_count = (next_u64() % max_len) + 1;
        let byte_start = (start_sec as usize) * SECTOR_SIZE;
        let byte_len = (sec_count as usize) * SECTOR_SIZE;

        if next_u64() % 2 == 0 {
            let mut wbuf = vec![0u8; byte_len];
            let pattern = (next_u64() & 0xFF) as u8;
            wbuf.fill(pattern);
            oracle[byte_start..byte_start + byte_len].fill(pattern);

            let act = dispatch_volume_filter(
                &mut vol,
                IrpMajorFunction::Write,
                SectorLba(start_sec),
                sec_count,
                &mut wbuf,
                |bidx, out| {
                    let off = (bidx as usize) * BLOCK_SIZE;
                    out.copy_from_slice(&base_disk[off..off + BLOCK_SIZE]);
                    Ok(())
                },
                |lba, data| {
                    swap_storage.borrow_mut().insert(lba, *data);
                    Ok(())
                },
                |lba, out| {
                    out.copy_from_slice(swap_storage.borrow().get(&lba).unwrap());
                    Ok(())
                },
            );
            assert!(matches!(
                act,
                DispatchAction::Complete {
                    status: STATUS_SUCCESS,
                    ..
                }
            ));
        } else {
            let mut rbuf = vec![0u8; byte_len];
            let act = dispatch_volume_filter(
                &mut vol,
                IrpMajorFunction::Read,
                SectorLba(start_sec),
                sec_count,
                &mut rbuf,
                |bidx, out| {
                    let off = (bidx as usize) * BLOCK_SIZE;
                    out.copy_from_slice(&base_disk[off..off + BLOCK_SIZE]);
                    Ok(())
                },
                |_, _| Ok(()),
                |lba, out| {
                    out.copy_from_slice(swap_storage.borrow().get(&lba).unwrap());
                    Ok(())
                },
            );
            match act {
                DispatchAction::Complete {
                    status: STATUS_SUCCESS,
                    information,
                } => {
                    assert_eq!(information, byte_len);
                    assert_eq!(&rbuf[..], &oracle[byte_start..byte_start + byte_len]);
                }
                DispatchAction::PassThrough => {
                    assert_eq!(
                        &base_disk[byte_start..byte_start + byte_len],
                        &oracle[byte_start..byte_start + byte_len]
                    );
                }
                other => panic!("unexpected read action: {other:?}"),
            }
        }
    }
}
