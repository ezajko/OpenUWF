//! Boundary & Failure-Mode Edge-Case Tests for openuwf-driver
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;

use openuwf_driver::cache::{CacheError, CacheLookup, OverlayCache, SwapExtentTable};
use openuwf_driver::minifilter::{MinifilterDecision, MinifilterExclusionTable};
use openuwf_driver::radix::{calculate_block_extents, SectorLba, BLOCK_SIZE};
use openuwf_protocol::ioctl::{OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC};

#[test]
fn test_calculate_block_extents_unaligned_and_empty() {
    // 0 sectors -> empty
    assert!(calculate_block_extents(SectorLba(10), 0).is_empty());

    // Start at sector 7 (last sector of block 0), span 17 sectors:
    // Block 0: 1 sector (512 bytes at offset 3584)
    // Block 1: 8 sectors (4096 bytes at offset 0)
    // Block 2: 8 sectors (4096 bytes at offset 0)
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
fn test_overlay_cache_overwrites_partial_tier2_and_empty_eviction() {
    let mut cache = OverlayCache::new(4096, 4096, 80, 92);

    // Evicting from empty Tier 1 returns Ok(false) when Tier 2 has capacity
    let swap_req = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (BLOCK_SIZE * 2) as u64,
        extents: [
            OuwfSwapExtentDescriptor {
                virtual_block_start: 0,
                physical_lba: 10_000,
                block_count: 2,
            },
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
            OuwfSwapExtentDescriptor::default(),
        ],
    };
    cache.configure_swap(&swap_req);
    assert!(!cache.evict_tier1_block_to_tier2(|_, _| Ok(())).unwrap());

    // Overwriting same RAM block multiple times must NOT double-count tier1_used_bytes
    let b0 = [0xAAu8; BLOCK_SIZE];
    let b0_v2 = [0xBBu8; BLOCK_SIZE];
    cache.write_block(5, &b0, |_, _| Ok(())).unwrap();
    cache.write_block(5, &b0_v2, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);

    // Write block 6 -> spills to Tier 2
    let disk: std::cell::RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> =
        std::cell::RefCell::new(HashMap::new());
    let b1 = [0x11u8; BLOCK_SIZE];
    cache
        .write_block(6, &b1, |lba, data| {
            disk.borrow_mut().insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert_eq!(cache.tier2_used_bytes(), 4096);

    // Partial write out of bounds -> InvalidExtent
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

    // Partial write on Tier 2 disk-backed block (read-modify-write)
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
fn test_swap_extent_table_multi_extent_and_reset() {
    let mut table = SwapExtentTable::new();
    assert_eq!(table.superblock_physical_lba(), None);

    let exts = [
        OuwfSwapExtentDescriptor {
            virtual_block_start: 0,
            physical_lba: 1000,
            block_count: 2, // block 0 = superblock, block 1 = usable
        },
        OuwfSwapExtentDescriptor {
            virtual_block_start: 2,
            physical_lba: 5000,
            block_count: 2, // blocks 2, 3 usable
        },
    ];
    table.configure(&exts, 4 * BLOCK_SIZE as u64);
    assert_eq!(table.superblock_physical_lba(), Some(1000));

    // Allocate across extent boundary
    assert_eq!(table.allocate_block().unwrap(), 1008); // block 1
    assert_eq!(table.allocate_block().unwrap(), 5000); // block 2
    assert_eq!(table.allocate_block().unwrap(), 5008); // block 3
    assert_eq!(
        table.allocate_block().unwrap_err(),
        CacheError::Tier2Exhausted
    );

    table.reset();
    assert_eq!(table.allocate_block().unwrap(), 1008);
}

#[test]
fn test_minifilter_edge_cases() {
    let mut table = MinifilterExclusionTable::new();
    assert!(!table.add_exclusion("   "));
    assert!(!table.remove_exclusion(r"C:\DoesNotExist"));
    assert!(table.record_commit_file("").is_err());
    assert!(table.record_commit_deletion("   ").is_err());

    table.set_protected_swap_path(r"C:\openuwf_swap.bin");
    // Read-only access on swap path is not denied as tamper; modifying access IS denied
    assert_eq!(
        table.evaluate_path(r"C:/openuwf_swap.bin", false),
        MinifilterDecision::Protected
    );
    assert_eq!(
        table.evaluate_path(r"C:/openuwf_swap.bin", true),
        MinifilterDecision::DenySwapTamper
    );

    table.add_exclusion(r"C:\Temp\");
    assert!(table.remove_exclusion(r"c:/temp"));
    assert!(table.list_exclusions().is_empty());
}

#[test]
fn test_calculate_block_extents_overflow_returns_empty() {
    use openuwf_driver::radix::{calculate_block_extents, SectorLba, MAX_EXTENT_SECTORS};

    assert!(calculate_block_extents(SectorLba(u64::MAX / 512), 100).is_empty());
    assert!(calculate_block_extents(SectorLba(0), u64::MAX).is_empty());
    // Non-overflowing huge sector_count that would previously attempt multi-GB Vec::with_capacity
    assert!(calculate_block_extents(SectorLba(0), u64::MAX / 512).is_empty());
    assert!(calculate_block_extents(SectorLba(0), 1u64 << 40).is_empty());
    assert!(calculate_block_extents(SectorLba(0), MAX_EXTENT_SECTORS + 1).is_empty());
    // Exact MAX_EXTENT_SECTORS bound succeeds
    let max_exts = calculate_block_extents(SectorLba(0), MAX_EXTENT_SECTORS);
    assert_eq!(max_exts.len(), (MAX_EXTENT_SECTORS as usize * 512) / 4096);
}

#[test]
fn test_overlay_cache_no_swap_leak_on_disk_error_and_partial_total_writes() {
    use openuwf_driver::cache::{CacheError, OverlayCache};
    use openuwf_driver::radix::BLOCK_SIZE;
    use openuwf_protocol::ioctl::{
        OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };

    let mut cache = OverlayCache::new(4096, 8192, 80, 92);
    let mut swap_req = OuwfSwapConfigReq::default();
    swap_req.magic = OUWF_PROTOCOL_MAGIC;
    swap_req.extent_count = 1;
    swap_req.total_swap_bytes = (BLOCK_SIZE * 3) as u64;
    swap_req.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 0,
        physical_lba: 5000,
        block_count: 3,
    };
    cache.configure_swap(&swap_req);

    // Fill Tier 1 with block 1
    let b = [0xAAu8; BLOCK_SIZE];
    cache.write_block(1, &b, |_, _| Ok(())).unwrap();

    // Failing Tier 2 write must NOT leak virtual block 1 or alter tier2_used_bytes
    let err = cache
        .write_block(2, &b, |_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(err, CacheError::DiskIoFailed);
    assert_eq!(cache.tier2_used_bytes(), 0);

    // Next Tier 2 write should still succeed at physical LBA 5008 (virtual block 1)
    let mut written_lba = None;
    cache
        .write_block(2, &b, |lba, _| {
            written_lba = Some(lba);
            Ok(())
        })
        .unwrap();
    assert_eq!(written_lba, Some(5008));

    // Failing eviction must also not leak swap slot
    let evict_err = cache
        .evict_tier1_block_to_tier2(|_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(evict_err, CacheError::DiskIoFailed);
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.tier2_used_bytes(), 4096);

    // Succeeding eviction uses virtual block 2 (physical LBA 5016)
    let mut evict_lba = None;
    assert!(cache
        .evict_tier1_block_to_tier2(|lba, _| {
            evict_lba = Some(lba);
            Ok(())
        })
        .unwrap());
    assert_eq!(evict_lba, Some(5016));

    // write_partial with usize::MAX offset must return InvalidExtent without panic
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

    // write_partial on cache miss succeeds and allocates 1 RAM block
    cache
        .write_partial(99, 0, &[0x55], |_, _| Ok(()), |_, _| Ok(()), |_, _| Ok(()))
        .unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
}

#[test]
fn test_sharded_map_raii_guard_releases_lock_on_panic() {
    use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
    use openuwf_driver::sharded_map::ShardedOverlayMap;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let map = ShardedOverlayMap::new(4);
    map.insert(7, CacheSlot::new_disk(1234));

    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = map.upsert_ram_or_disk::<_, ()>(7, &[0u8; BLOCK_SIZE], |_, _| {
            panic!("simulated I/O panic inside closure");
        });
    }));
    assert!(res.is_err());

    // Shard spinlock must be released via RAII Drop, so subsequent lookup does NOT deadlock
    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(map.lookup_copy(7, &mut buf), Some(Ok(1234)));
}

#[test]
fn test_minifilter_drive_root_and_duplicate_slashes() {
    use openuwf_driver::minifilter::MinifilterExclusionTable;

    let mut table = MinifilterExclusionTable::new();
    assert!(table.add_exclusion(r"C:\"));
    assert!(table.is_excluded(r"C:\Users\Student\doc.txt"));
    assert!(table.is_excluded(r"c://users//student/doc.txt"));
    assert!(!table.is_excluded(r"D:\Users\Student\doc.txt"));
}

#[test]
fn test_cdo_superblock_sync_volume_index_bounds_and_read_io_error() {
    use openuwf_driver::cache::CacheError;
    use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
    use openuwf_driver::dispatch::{
        dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_IO_DEVICE_ERROR,
    };
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE};
    use openuwf_protocol::ioctl::OuwfBootSuperblock;

    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));
    cdo.register_volume(VolumeFilterExtension::new(35, core::ptr::null_mut())); // >= 32 must not panic on shift

    let mut sb = OuwfBootSuperblock::default();
    sb.thaw_reboots_remaining = 2;
    sb.is_active = 0;
    sb.update_checksum();
    let reply = cdo.update_superblock(&sb);
    assert_eq!(reply.status_code, 0);

    let status = cdo.get_status();
    assert_eq!(status.is_active, 0);
    assert_eq!(status.thaw_reboots_remaining, 2);

    // Tier 2 read failure must propagate STATUS_IO_DEVICE_ERROR rather than PassThrough
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();
    vol.overlay_cache = openuwf_driver::cache::OverlayCache::new(0, 8192, 80, 92);
    let mut swap_req = openuwf_protocol::ioctl::OuwfSwapConfigReq::default();
    swap_req.extent_count = 1;
    swap_req.total_swap_bytes = (BLOCK_SIZE * 2) as u64;
    swap_req.extents[0].block_count = 2;
    swap_req.extents[0].physical_lba = 9000;
    vol.overlay_cache.configure_swap(&swap_req);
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

#[test]
fn test_dispatch_multi_sector_unaligned_dirty_read_merge_and_unaligned_ioctl() {
    use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
    use openuwf_driver::dispatch::{
        dispatch_control_device, dispatch_volume_filter, DispatchAction, IrpMajorFunction,
        STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTOR_SIZE};
    use openuwf_protocol::ioctl::{
        OuwfSetStateReq, IOCTL_OUWF_SET_NEXT_STATE, OUWF_PROTOCOL_MAGIC,
    };

    // 1. Unaligned input buffer + output_buffer = None on CDO IOCTL
    let mut cdo = ControlDeviceExtension::new();
    let req = OuwfSetStateReq {
        magic: OUWF_PROTOCOL_MAGIC,
        enable_protection: 1,
        immediate: 1,
        thaw_reboots_count: 0,
    };
    // SAFETY:
    // 1. Pointer Validity: `req` is a valid stack value of size `size_of::<OuwfSetStateReq>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Local to this unit test.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `req`.
    let raw = unsafe {
        core::slice::from_raw_parts(
            &req as *const OuwfSetStateReq as *const u8,
            core::mem::size_of::<OuwfSetStateReq>(),
        )
    };
    // Shift by 1 byte in a larger buffer to force unaligned pointer
    let mut unaligned = vec![0xAAu8];
    unaligned.extend_from_slice(raw);
    let act = dispatch_control_device(
        &mut cdo,
        IrpMajorFunction::DeviceControl,
        Some(IOCTL_OUWF_SET_NEXT_STATE),
        Some(&unaligned[1..]),
        None,
    );
    assert!(matches!(
        act,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    ));

    // 2. Multi-sector unaligned read spanning clean block 0 and dirty block 1
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    let mut base_disk = vec![0x11u8; BLOCK_SIZE * 4];
    base_disk[BLOCK_SIZE..BLOCK_SIZE * 2].fill(0x22);

    // Dirty only sector 9..11 (inside block 1)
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

    // Read 6 sectors starting at sector 6 (spans tail of clean block 0 + head of dirty block 1)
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
    // Sectors 6..7 (block 0) -> 0x11; sector 8 (block 1 clean) -> 0x22; sectors 9..10 (dirty) -> 0x99; sector 11 (clean) -> 0x22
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
#[allow(deprecated)]
fn test_stress_overlay_dispatch_and_radix_tree_against_oracles() {
    use openuwf_driver::cache::OverlayCache;
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{CacheSlot, RadixTree, SectorLba, BLOCK_SIZE, SECTOR_SIZE};
    use openuwf_protocol::ioctl::{
        OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };
    use std::collections::{BTreeMap, HashMap};

    let mut prng: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        prng
    };

    // 1. Stress OverlayCache + dispatch_volume_filter against flat byte oracle (16 blocks = 128 sectors)
    const TOTAL_BLOCKS: usize = 16;
    const TOTAL_SECTORS: u64 = (TOTAL_BLOCKS * 8) as u64;
    let base_disk = vec![0x3Au8; TOTAL_BLOCKS * BLOCK_SIZE];
    let mut oracle = base_disk.clone();

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();
    // Small Tier 1 (4 blocks) + Tier 2 (16 blocks) so writes spill over to Tier 2
    vol.overlay_cache =
        OverlayCache::new((4 * BLOCK_SIZE) as u64, (20 * BLOCK_SIZE) as u64, 80, 92);
    let mut swap_req = OuwfSwapConfigReq::default();
    swap_req.magic = OUWF_PROTOCOL_MAGIC;
    swap_req.extent_count = 1;
    swap_req.total_swap_bytes = (20 * BLOCK_SIZE) as u64;
    swap_req.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 0,
        physical_lba: 50_000,
        block_count: 20,
    };
    vol.overlay_cache.configure_swap(&swap_req);

    let swap_storage: std::cell::RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> =
        std::cell::RefCell::new(HashMap::new());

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

    drop(vol);
    // 2. Stress RadixTree random inserts/overwrites/drop against BTreeMap oracle
    {
        let mut tree = RadixTree::new();
        let mut map_oracle: BTreeMap<u64, u8> = BTreeMap::new();
        for _ in 0..800 {
            let key = next_u64() % 200; // Sparse + frequent overwrites
            let val = (next_u64() & 0xFF) as u8;
            let data = [val; BLOCK_SIZE];
            tree.insert(key, CacheSlot::new_ram(&data)).unwrap();
            map_oracle.insert(key, val);
        }
        assert_eq!(tree.dirty_count(), map_oracle.len());
        for (&k, &v) in &map_oracle {
            let slot = tree.get(k).unwrap().unwrap();
            assert_eq!(slot.ram_data().unwrap()[0], v);
        }
    }
}

#[test]
#[allow(deprecated)]
fn test_radix_tree_concurrent_readers_with_deferred_reclamation() {
    use openuwf_driver::radix::{CacheSlot, RadixTree, BLOCK_SIZE};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    {
        let tree = Arc::new(RadixTree::new());
        let done = Arc::new(AtomicBool::new(false));

        let mut readers = Vec::new();
        for tid in 0..4u64 {
            let t = tree.clone();
            let d = done.clone();
            readers.push(std::thread::spawn(move || {
                let mut i = tid;
                while !d.load(Ordering::Relaxed) {
                    let _ = t.get(i % 300);
                    i = i.wrapping_add(7);
                }
            }));
        }

        // Trigger multiple Node4 -> Node16 -> Node48 -> Node256 growths while readers traverse
        for k in 0..300u64 {
            let data = [(k & 0xFF) as u8; BLOCK_SIZE];
            tree.insert_concurrent(k, CacheSlot::new_ram(&data))
                .unwrap();
        }

        done.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }

        assert_eq!(tree.dirty_count(), 300);
        for k in 0..300u64 {
            let slot = tree.get(k).unwrap().unwrap();
            assert_eq!(slot.ram_data().unwrap()[0], (k & 0xFF) as u8);
        }
        // Perform one final concurrent insert with zero active readers so any remaining
        // retired internal nodes are drained deterministically.
        tree.insert_concurrent(300, CacheSlot::new_ram(&[0xEE; BLOCK_SIZE]))
            .unwrap();
        assert_eq!(tree.pending_retired_count(), 0);
        assert!(tree.reclaimed_retired_count() > 0);
    }
}

#[test]
fn test_ioctl_add_passthrough_extent_validation_and_bypass() {
    use openuwf_driver::cache::CacheError;
    use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
    use openuwf_driver::dispatch::{
        dispatch_control_device, dispatch_volume_filter, DispatchAction, IrpMajorFunction,
        STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, SECTOR_SIZE};
    use openuwf_protocol::ioctl::{
        OuwfBasicReply, OuwfExtentReq, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT, OUWF_PROTOCOL_MAGIC,
    };

    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));

    // Short buffer rejected
    let mut out = [0u8; core::mem::size_of::<OuwfBasicReply>()];
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(&[0u8; 8]),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0
        }
    );

    // Invalid sector_count == 0 and overflow rejected
    let invalid_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 100,
        sector_count: 0,
        flags: 0,
        _padding: 0,
    };
    // SAFETY:
    // 1. Pointer Validity: `invalid_req` is a valid stack value of size `size_of::<OuwfExtentReq>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Local to this unit test.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `invalid_req`.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &invalid_req as *const OuwfExtentReq as *const u8,
            core::mem::size_of::<OuwfExtentReq>(),
        )
    };
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: out.len()
        }
    );

    // Register valid passthrough extent [80, 96) on volume 0
    let valid_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 80,
        sector_count: 16,
        flags: 1,
        _padding: 0,
    };
    // SAFETY:
    // 1. Pointer Validity: `valid_req` is a valid stack value of size `size_of::<OuwfExtentReq>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Local to this unit test.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `valid_req`.
    let valid_bytes = unsafe {
        core::slice::from_raw_parts(
            &valid_req as *const OuwfExtentReq as *const u8,
            core::mem::size_of::<OuwfExtentReq>(),
        )
    };
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(valid_bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    // Duplicate registration is idempotent
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(valid_bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    assert_eq!(cdo.volumes[0].passthrough_extents.len(), 1);

    let vol = &mut cdo.volumes[0];
    let mut write_buf = vec![0xA5u8; SECTOR_SIZE * 8];
    // Write inside passthrough extent [80, 88) bypasses CoW even while Frozen
    let act_pt_write = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Write,
        SectorLba(80),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(act_pt_write, DispatchAction::PassThrough);
    assert_eq!(vol.redirected_write_ops, 0);

    // Read inside passthrough extent [80, 88) also passes through
    let act_pt_read = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Read,
        SectorLba(80),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(act_pt_read, DispatchAction::PassThrough);

    // Write outside passthrough extent [160, 168) is redirected to overlay
    let act_cow = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Write,
        SectorLba(160),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok::<(), CacheError>(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        act_cow,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: SECTOR_SIZE * 8
        }
    );
    assert_eq!(vol.redirected_write_ops, 1);
}

#[test]
fn test_ioctl_commit_extents_flushes_tier1_and_tier2_and_preserves_on_io_error() {
    use openuwf_driver::cache::CacheError;
    use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
    use openuwf_driver::dispatch::{
        dispatch_control_device, DispatchAction, IrpMajorFunction, STATUS_IO_DEVICE_ERROR,
        STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{BLOCK_SIZE, SECTORS_PER_BLOCK};
    use openuwf_protocol::ioctl::{
        OuwfBasicReply, OuwfExtentReq, OuwfOverlayConfigReq, OuwfSwapConfigReq,
        OuwfSwapExtentDescriptor, IOCTL_OUWF_COMMIT_EXTENTS, OUWF_PROTOCOL_MAGIC,
    };
    use std::collections::HashMap;

    let mut cdo = ControlDeviceExtension::new();
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    // Tier 1 holds 1 block (4096 B); Tier 2 holds 2 blocks
    vol.configure_overlay(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 2,
        tier1_max_bytes: BLOCK_SIZE as u64,
        tier2_max_bytes: (BLOCK_SIZE * 4) as u64,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });
    let mut swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (BLOCK_SIZE * 4) as u64,
        ..Default::default()
    };
    swap_cfg.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 1,
        block_count: 3,
        physical_lba: 5000,
    };
    vol.configure_swap(&swap_cfg);

    let mut swap_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    // Write block 1 (Tier 1), block 2 (Tier 2), and block 10 (Tier 2, outside commit range)
    vol.overlay_cache
        .write_block(1, &[0x11u8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    vol.overlay_cache
        .write_block(2, &[0x22u8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    vol.overlay_cache
        .write_block(10, &[0xAAu8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    cdo.register_volume(vol);

    // 1. Failing base_writer preserves uncommitted blocks
    let commit_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: SECTORS_PER_BLOCK,
        sector_count: SECTORS_PER_BLOCK * 2, // blocks 1 and 2
        flags: 0,
        _padding: 0,
    };
    let err_reply = cdo.handle_commit_extents_with(
        &commit_req,
        |_, _| Err(CacheError::DiskIoFailed),
        |lba, buf| {
            *buf = *swap_disk.get(&lba).unwrap();
            Ok(())
        },
    );
    assert_eq!(err_reply.status_code, STATUS_IO_DEVICE_ERROR);
    assert_eq!(cdo.volumes[0].overlay_cache.stats(2).dirty_radix_nodes, 3);

    // 2. Successful commit flushes blocks 1 and 2 to base_disk, leaves block 10 dirty
    let mut base_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    let ok_reply = cdo.handle_commit_extents_with(
        &commit_req,
        |block_idx, buf| {
            base_disk.insert(block_idx, *buf);
            Ok(())
        },
        |lba, buf| {
            *buf = *swap_disk.get(&lba).unwrap();
            Ok(())
        },
    );
    assert_eq!(ok_reply.status_code, STATUS_SUCCESS);
    assert_eq!(ok_reply.message_id, 2);
    assert_eq!(base_disk.get(&1).unwrap()[0], 0x11);
    assert_eq!(base_disk.get(&2).unwrap()[0], 0x22);
    assert!(!base_disk.contains_key(&10));
    let stats = cdo.volumes[0].overlay_cache.stats(2);
    assert_eq!(stats.dirty_radix_nodes, 1);
    assert_eq!(stats.tier1_ram_used_bytes, 0);
    assert_eq!(stats.tier2_disk_used_bytes, BLOCK_SIZE as u64);

    // 3. Dispatch IOCTL_OUWF_COMMIT_EXTENTS via dispatch_control_device for remaining block 10
    let commit_10 = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 10 * SECTORS_PER_BLOCK,
        sector_count: SECTORS_PER_BLOCK,
        flags: 0,
        _padding: 0,
    };
    // SAFETY:
    // 1. Pointer Validity: `commit_10` is a valid stack value of size `size_of::<OuwfExtentReq>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Local to this unit test.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `commit_10`.
    let req_bytes = unsafe {
        core::slice::from_raw_parts(
            &commit_10 as *const OuwfExtentReq as *const u8,
            core::mem::size_of::<OuwfExtentReq>(),
        )
    };
    let mut out = [0u8; core::mem::size_of::<OuwfBasicReply>()];
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_COMMIT_EXTENTS),
            Some(req_bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    assert_eq!(cdo.volumes[0].overlay_cache.stats(2).dirty_radix_nodes, 0);
    assert_eq!(cdo.volumes[0].overlay_cache.used_bytes(), 0);
}

#[test]
fn test_dirty_region_bitmap_fast_path_aliasing_and_rollback() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{dispatch_volume_filter, DispatchAction, IrpMajorFunction};
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
    use openuwf_driver::sharded_map::DirtyRegionBitmap;

    // 1. Unit check: DirtyRegionBitmap region granularity, modular aliasing, and clear()
    let bitmap = DirtyRegionBitmap::new(4, 2); // 4 blocks/region, 128 regions total
    assert!(bitmap.is_range_clean(0, 15));
    bitmap.mark_block_dirty(9); // region 2
    assert!(!bitmap.is_range_clean(8, 11));
    assert!(bitmap.is_range_clean(0, 7));
    // Span exceeding bitmap capacity conservatively reports dirty (false)
    assert!(!bitmap.is_range_clean(0, 4 * 128));
    bitmap.clear();
    assert!(bitmap.is_range_clean(0, 15));

    // 2. Integration check: VolumeFilterExtension read fast-path vs dirty region
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    let mut buf = vec![0x5Au8; SECTOR_SIZE * 8];
    // Clean region read returns PassThrough without touching disk_reader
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

    // Write to block 512 (region 2) marks that region dirty; reading block 512 hits overlay,
    // while reading untouched region 0 (block 0) still takes the PassThrough fast-path.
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

    // Rollback clears bitmap back to clean
    vol.rollback();
    assert!(vol.overlay_cache.is_block_range_clean(512, 512));
}

#[test]
fn test_dispatch_volume_trim_reclaims_overlay_without_forwarding_when_frozen() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_trim, DispatchAction, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK};
    use openuwf_protocol::ioctl::{
        OuwfOverlayConfigReq, OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.configure_overlay(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 2,
        tier1_max_bytes: BLOCK_SIZE as u64,
        tier2_max_bytes: (BLOCK_SIZE * 4) as u64,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });
    let mut swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (BLOCK_SIZE * 4) as u64,
        ..Default::default()
    };
    swap_cfg.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 1,
        block_count: 3,
        physical_lba: 9000,
    };
    vol.configure_swap(&swap_cfg);

    // Populate block 1 (Tier 1), block 2 (Tier 2), and block 20 (Tier 2, outside trim)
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

    // Invalid zero-sector or overflow TRIM rejected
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

    // Passthrough extent TRIM passes through to lower disk
    assert!(vol.add_passthrough_extent(500, 16, 0));
    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(500), 8),
        DispatchAction::PassThrough
    );

    // Frozen TRIM on blocks 1..3 reclaims both Tier 1 and Tier 2 blocks and completes locally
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

    // Thawed TRIM passes through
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
    use openuwf_driver::cache::OverlayCache;
    use openuwf_driver::radix::BLOCK_SIZE;
    use openuwf_protocol::ioctl::{
        OuwfOverlayConfigReq, OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };

    let mut cache = OverlayCache::default();
    // Tier 1 = 0, Tier 2 = 2 data blocks (total_swap_bytes = 3 * BLOCK_SIZE including block 0 superblock)
    cache.configure(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 1,
        tier1_max_bytes: 0,
        tier2_max_bytes: (BLOCK_SIZE * 2) as u64,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });
    let mut swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (BLOCK_SIZE * 3) as u64,
        ..Default::default()
    };
    swap_cfg.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 1,
        block_count: 2,
        physical_lba: 4000,
    };
    cache.configure_swap(&swap_cfg);

    // Repeat 10 cycles of filling both Tier 2 slots and reclaiming via TRIM/commit.
    // Without SwapExtentTable free-list recycling, cycle 2 would fail with CapacityExceeded.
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
fn test_cross_region_bitmap_read_and_partial_passthrough_overlap() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK};

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());

    // 1. Cross-region DirtyRegionBitmap read:
    // Region 0 covers blocks 0..256; Region 1 covers blocks 256..512.
    // Dirty block 256 (first block of Region 1), leave block 255 (last block of Region 0) clean.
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

    // Multi-block read spanning block 255 (Region 0, clean) and block 256 (Region 1, dirty)
    // must NOT take the PassThrough fast-path; it must merge base block 255 + dirty block 256.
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

    // 2. Partial overlap with passthrough extent [80, 96):
    // A write [76, 84) partially straddling the boundary is NOT fully contained,
    // so it routes through CoW overlay rather than silently bypassing protection.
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
fn test_recycled_tier2_lba_write_and_evict_failure_preserves_swap_table() {
    use openuwf_driver::cache::{CacheError, OverlayCache};
    use openuwf_driver::radix::BLOCK_SIZE;
    use openuwf_protocol::ioctl::{
        OuwfOverlayConfigReq, OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };
    use std::collections::HashMap;

    let mut cache = OverlayCache::default();
    // Tier 1 = 1 block, Tier 2 = 2 data blocks
    cache.configure(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 2,
        tier1_max_bytes: BLOCK_SIZE as u64,
        tier2_max_bytes: (BLOCK_SIZE * 2) as u64,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });
    let mut swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (BLOCK_SIZE * 3) as u64,
        ..Default::default()
    };
    swap_cfg.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 1,
        block_count: 2,
        physical_lba: 6000,
    };
    cache.configure_swap(&swap_cfg);

    let mut swap_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    // Fill Tier 1 (block 1), then write block 2 and block 3 into Tier 2 (swap LBAs 6000, 6008)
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

    // Free block 2 -> puts LBA 6000 on free_blocks while block 3 (LBA 6008) stays live
    assert_eq!(cache.reclaim_block_range(2, 3), 1);

    // 1. Failing write_block pops recycled LBA 6000 and must push 6000 back on error
    // (NOT decrement next_free_virtual_block onto live block 3's LBA 6008!)
    let err = cache
        .write_block(4, &[0x44; BLOCK_SIZE], |_, _| Err(CacheError::DiskIoFailed))
        .unwrap_err();
    assert_eq!(err, CacheError::DiskIoFailed);

    // 2. Subsequent write_block succeeds and gets LBA 6000 (not 6008!)
    let mut got_lba = None;
    cache
        .write_block(4, &[0x44; BLOCK_SIZE], |lba, data| {
            got_lba = Some(lba);
            swap_disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert_eq!(got_lba, Some(6000));

    // Block 3's data at LBA 6008 was never overwritten
    let mut out3 = [0u8; BLOCK_SIZE];
    cache
        .read_block(3, &mut out3, |lba, dst| {
            *dst = *swap_disk.get(&lba).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(out3[0], 0x33);

    // 3. Also test evict_tier1_block_to_tier2 error rollback on a recycled LBA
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
fn test_trim_inward_4k_rounding_preserves_partial_boundary_blocks() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{dispatch_volume_trim, DispatchAction, STATUS_SUCCESS};
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK};

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    for blk in 0..3u64 {
        vol.overlay_cache
            .write_block(blk, &[(0xA0 + blk as u8); BLOCK_SIZE], |_, _| Ok(()))
            .unwrap();
    }
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 3);

    // Sub-4KB TRIM inside block 0 [sectors 1..7) must NOT wipe block 0
    assert_eq!(
        dispatch_volume_trim(&mut vol, SectorLba(1), 6),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 3);

    // Unaligned TRIM spanning sectors [4..20) fully covers ONLY block 1 [8..16),
    // leaving boundary dirty blocks 0 [0..8) and 2 [16..24) intact.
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
        openuwf_driver::cache::CacheLookup::HitRam
    ));
    assert_eq!(out[0], 0xA0);
    assert!(matches!(
        vol.overlay_cache
            .read_block(1, &mut out, |_, _| Ok(()))
            .unwrap(),
        openuwf_driver::cache::CacheLookup::Miss
    ));
    assert!(matches!(
        vol.overlay_cache
            .read_block(2, &mut out, |_, _| Ok(()))
            .unwrap(),
        openuwf_driver::cache::CacheLookup::HitRam
    ));
    assert_eq!(out[0], 0xA2);

    // Aligned TRIM [16..24) reclaims block 2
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

#[test]
fn test_volume_device_control_dsm_trim_routing_and_validation() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_device_control, dispatch_volume_filter_with_ioctl, DeviceDataSetRange,
        DeviceManageDataSetAttributes, DispatchAction, IrpMajorFunction, DEVICE_DSM_ACTION_TRIM,
        IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, STATUS_BUFFER_TOO_SMALL,
        STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE};

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.overlay_cache
        .write_block(1, &[0x11; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    vol.overlay_cache
        .write_block(3, &[0x33; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();

    // Unrelated IOCTL passes through
    assert_eq!(
        dispatch_volume_device_control(&mut vol, 0x002D_0000, Some(&[])),
        DispatchAction::PassThrough
    );

    // Short DSM buffer -> STATUS_BUFFER_TOO_SMALL
    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&[0u8; 8])
        ),
        DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0
        }
    );

    // Non-TRIM DSM action passes through
    let non_trim = DeviceManageDataSetAttributes {
        size: core::mem::size_of::<DeviceManageDataSetAttributes>() as u32,
        action: 0,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 28,
        data_set_ranges_length: 16,
    };
    let mut non_trim_buf = vec![0u8; 44];
    // SAFETY:
    // 1. Pointer Validity: `non_trim` is 28 bytes and `non_trim_buf` is 44 bytes.
    // 2. Alignment: Copying raw `u8` bytes does not require destination struct alignment.
    // 3. Thread Synchronization: Single-threaded local test buffers.
    // 4. Memory Ownership: Non-overlapping local stack/Vec allocations.
    unsafe {
        core::ptr::copy_nonoverlapping(
            &non_trim as *const _ as *const u8,
            non_trim_buf.as_mut_ptr(),
            28,
        );
    }
    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&non_trim_buf)
        ),
        DispatchAction::PassThrough
    );

    // Out-of-bounds range offset -> STATUS_INVALID_PARAMETER
    let bad_dsm = DeviceManageDataSetAttributes {
        size: 28,
        action: DEVICE_DSM_ACTION_TRIM,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 128,
        data_set_ranges_length: 16,
    };
    let mut bad_buf = vec![0u8; 44];
    // SAFETY:
    // 1. Pointer Validity: `bad_dsm` is 28 bytes and `bad_buf` is 44 bytes.
    // 2. Alignment: Copying raw `u8` bytes does not require destination struct alignment.
    // 3. Thread Synchronization: Single-threaded local test buffers.
    // 4. Memory Ownership: Non-overlapping local stack/Vec allocations.
    unsafe {
        core::ptr::copy_nonoverlapping(&bad_dsm as *const _ as *const u8, bad_buf.as_mut_ptr(), 28);
    }
    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&bad_buf)
        ),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0
        }
    );

    // Valid DSM TRIM via dispatch_volume_filter_with_ioctl reclaims block 1 (offset 4096, len 4096)
    // and preserves block 3.
    let hdr = DeviceManageDataSetAttributes {
        size: 28,
        action: DEVICE_DSM_ACTION_TRIM,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 28,
        data_set_ranges_length: 16,
    };
    let range = DeviceDataSetRange {
        starting_offset: BLOCK_SIZE as i64,
        length_in_bytes: BLOCK_SIZE as u64,
    };
    let mut trim_buf = vec![0u8; 44];
    // SAFETY:
    // 1. Pointer Validity: `hdr` (28B) + `range` (16B) fit within `trim_buf` (44B).
    // 2. Alignment: Copying raw `u8` bytes requires alignment 1.
    // 3. Thread Synchronization: Single-threaded local test buffers.
    // 4. Memory Ownership: Non-overlapping local stack/Vec allocations.
    unsafe {
        core::ptr::copy_nonoverlapping(&hdr as *const _ as *const u8, trim_buf.as_mut_ptr(), 28);
        core::ptr::copy_nonoverlapping(
            &range as *const _ as *const u8,
            trim_buf.as_mut_ptr().add(28),
            16,
        );
    }
    assert_eq!(
        dispatch_volume_filter_with_ioctl(
            &mut vol,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES),
            SectorLba(0),
            0,
            &mut trim_buf,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 1);
    assert_eq!(
        vol.overlay_cache.stats(2).tier1_ram_used_bytes,
        BLOCK_SIZE as u64
    );
}

#[test]
fn test_sector_lba_overflow_protection() {
    use openuwf_driver::radix::{calculate_block_extents, SectorLba, SECTOR_SIZE};

    assert_eq!(
        SectorLba(17).checked_to_byte_offset(),
        Some(17 * SECTOR_SIZE as u64)
    );
    assert_eq!(SectorLba(u64::MAX).checked_to_byte_offset(), None);
    assert_eq!(
        SectorLba((u64::MAX / SECTOR_SIZE as u64) + 1).checked_to_byte_offset(),
        None
    );
    // Saturating conversion never panics or wraps back to block 0 in release builds
    assert_eq!(SectorLba(u64::MAX).to_byte_offset(), u64::MAX);
    assert!(calculate_block_extents(SectorLba(u64::MAX), 8).is_empty());
    assert!(calculate_block_extents(SectorLba((u64::MAX / SECTOR_SIZE as u64) - 2), 8).is_empty());
}

#[test]
fn test_volume_write_bounds_empty_and_information_reporting() {
    use openuwf_driver::cache::CacheError;
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_BUFFER_TOO_SMALL,
        STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    };
    use openuwf_driver::radix::{SectorLba, SECTOR_SIZE};

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    // 1. Zero-sector write while Frozen must be rejected, not silently completed as SUCCESS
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

    // 2. Short buffer must return STATUS_BUFFER_TOO_SMALL instead of panicking in slice indexing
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

    // 3. Oversized MDL transfer buffer must report information == total_bytes (1024), not buffer.len() (4096)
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
fn test_volume_power_dispatch_blocks_only_set_hibernate() {
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{
        dispatch_volume_filter, dispatch_volume_power, DispatchAction, IrpMajorFunction,
        IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE, STATUS_NOT_SUPPORTED,
    };
    use openuwf_driver::radix::SectorLba;

    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.freeze();

    // Only IRP_MN_SET_POWER + PowerSystemHibernate while Frozen is blocked
    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE),
        DispatchAction::Complete {
            status: STATUS_NOT_SUPPORTED,
            information: 0,
        }
    );
    // S3 sleep (3), S5 shutdown (6), and QueryPower (0x03) must pass through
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

    // Generic parameterless dispatch does not fabricate a Hibernate Power IRP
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

    // Thawed volume allows Hibernate
    vol.thaw(1);
    assert_eq!(
        dispatch_volume_power(&vol, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE),
        DispatchAction::PassThrough
    );
}

#[test]
fn test_concurrent_shared_volume_reads_without_mut() {
    use core::sync::atomic::Ordering;
    use openuwf_driver::device::VolumeFilterExtension;
    use openuwf_driver::dispatch::{dispatch_volume_read, DispatchAction, STATUS_SUCCESS};
    use openuwf_driver::radix::{SectorLba, BLOCK_SIZE};
    use std::sync::Arc;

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
        handles.push(std::thread::spawn(move || {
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
fn test_update_superblock_permanent_thaw_vs_last_reboot() {
    use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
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

    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));

    // Case 1: Armed (is_active = 1, thaw_reboots_remaining = 0) -> next boot active
    assert_eq!(cdo.update_superblock(&make_sb(1, 0)).status_code, 0);
    assert!(cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    // Case 2: Permanently thawed (is_active = 0, thaw_reboots_remaining = 0) -> next boot NOT active
    assert_eq!(cdo.update_superblock(&make_sb(0, 0)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);

    // Case 3: Last thawed reboot (is_active = 0, thaw_reboots_remaining = 1) -> next boot re-arms
    assert_eq!(cdo.update_superblock(&make_sb(0, 1)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    // Case 4: Multi-reboot thaw (is_active = 0, thaw_reboots_remaining = 2) -> next boot remains thawed
    assert_eq!(cdo.update_superblock(&make_sb(0, 2)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);
}

#[test]
fn test_sharded_map_concurrent_clear_and_insert_no_lost_dirty_bits() {
    use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
    use openuwf_driver::sharded_map::ShardedOverlayMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let map = Arc::new(ShardedOverlayMap::new(16));

    for _round in 0..20 {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for tid in 0..4u64 {
            let m = map.clone();
            let s = stop.clone();
            handles.push(std::thread::spawn(move || {
                let mut i = 0u64;
                while !s.load(Ordering::Relaxed) {
                    // Spread across all 16 shards and multiple 256-block bitmap regions
                    let blk = (tid * 1024) + ((i % 32) * 256);
                    m.insert(blk, CacheSlot::new_ram(&[0x3Cu8; BLOCK_SIZE]));
                    i += 1;
                }
            }));
        }

        let clear_map = map.clone();
        let clear_stop = stop.clone();
        let clearer = std::thread::spawn(move || {
            for _ in 0..10 {
                clear_map.clear();
                std::thread::yield_now();
            }
            clear_stop.store(true, Ordering::Relaxed);
        });

        clearer.join().unwrap();
        for h in handles {
            h.join().unwrap();
        }

        let mut tmp = [0u8; BLOCK_SIZE];
        for tid in 0..4u64 {
            for r in 0..32u64 {
                let blk = (tid * 1024) + (r * 256);
                if map.lookup_copy(blk, &mut tmp).is_some() {
                    assert!(
                        !map.is_block_range_clean(blk, blk),
                        "dirty bitmap missing bit for live block {blk} after concurrent clear+insert"
                    );
                }
            }
        }
        map.clear();
    }
}

#[test]
fn test_sharded_map_update_existing_partial_concurrent_and_tier2_eviction() {
    use openuwf_driver::cache::{CacheError, OverlayCache};
    use openuwf_driver::radix::{CacheSlot, SectorLba, BLOCK_SIZE};
    use openuwf_driver::sharded_map::ShardedOverlayMap;
    use openuwf_protocol::ioctl::{
        OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    // Part A: Concurrent non-overlapping partial updates + concurrent Tier 1 -> Tier 2 eviction
    // must never drop either partial write.
    let map = Arc::new(ShardedOverlayMap::new(8));
    map.insert(42, CacheSlot::new_ram(&[0x11u8; BLOCK_SIZE]));
    let swap_store: Arc<Mutex<HashMap<u64, [u8; BLOCK_SIZE]>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let m_left = map.clone();
    let s_left = swap_store.clone();
    let t_left = std::thread::spawn(move || {
        for pass in 0..20u8 {
            let half = [0xA0u8.wrapping_add(pass); 2048];
            let updated = m_left
                .update_existing_partial(
                    42,
                    0,
                    &half,
                    |lba, dst| {
                        let guard = s_left.lock().unwrap();
                        *dst = *guard.get(&lba).unwrap();
                        Ok::<(), ()>(())
                    },
                    |lba, src| {
                        s_left.lock().unwrap().insert(lba, *src);
                        Ok::<(), ()>(())
                    },
                )
                .unwrap();
            assert!(updated);
        }
    });

    let m_right = map.clone();
    let s_right = swap_store.clone();
    let t_right = std::thread::spawn(move || {
        for pass in 0..20u8 {
            let half = [0xC0u8.wrapping_add(pass); 2048];
            let updated = m_right
                .update_existing_partial(
                    42,
                    2048,
                    &half,
                    |lba, dst| {
                        let guard = s_right.lock().unwrap();
                        *dst = *guard.get(&lba).unwrap();
                        Ok::<(), ()>(())
                    },
                    |lba, src| {
                        s_right.lock().unwrap().insert(lba, *src);
                        Ok::<(), ()>(())
                    },
                )
                .unwrap();
            assert!(updated);
        }
    });

    let m_evict = map.clone();
    let s_evict = swap_store.clone();
    let t_evict = std::thread::spawn(move || {
        let _ = m_evict.evict_one_tier1_to_tier2(|_, data| {
            s_evict.lock().unwrap().insert(9000, *data);
            Ok::<u64, ()>(9000)
        });
    });

    t_left.join().unwrap();
    t_right.join().unwrap();
    t_evict.join().unwrap();

    let mut verify = [0u8; BLOCK_SIZE];
    match map.lookup_copy(42, &mut verify).unwrap() {
        Err(()) => {}
        Ok(lba) => {
            verify = *swap_store.lock().unwrap().get(&lba).unwrap();
        }
    }
    assert_eq!(&verify[0..2048], &[0xA0u8.wrapping_add(19); 2048]);
    assert_eq!(&verify[2048..4096], &[0xC0u8.wrapping_add(19); 2048]);

    // Part B: Tier 2 partial write error in OverlayCache::write_partial propagates DiskIoFailed cleanly
    // Note: Virtual block 0 of swap is reserved for the Boot Superblock, so provide 2 blocks (8 KB).
    let mut cache = OverlayCache::new(0, (2 * BLOCK_SIZE) as u64, 80, 92);
    let mut extents = [OuwfSwapExtentDescriptor::default(); 16];
    extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 0,
        physical_lba: 5000,
        block_count: 2,
    };
    cache.configure_swap(&OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (2 * BLOCK_SIZE) as u64,
        extents,
    });
    let tier2_disk: std::cell::RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> =
        std::cell::RefCell::new(HashMap::new());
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
fn test_sharded_map_never_holds_spinlocks_during_io_callbacks() {
    use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
    use openuwf_driver::sharded_map::ShardedOverlayMap;

    // Single-shard map forces every re-entrant lookup/insert inside callbacks to hit
    // the exact same shard lock; previously this deadlocked immediately.
    let map = ShardedOverlayMap::new(1);
    map.insert(1, CacheSlot::new_ram(&[0x11u8; BLOCK_SIZE]));

    // 1. evict_one_tier1_to_tier2 executes spill_writer outside the shard spinlock
    let evicted = map
        .evict_one_tier1_to_tier2(|key, data| {
            let mut snap = [0u8; BLOCK_SIZE];
            assert_eq!(map.lookup_copy(key, &mut snap), Some(Err(())));
            assert_eq!(snap, *data);
            map.insert(99, CacheSlot::new_ram(&[0x99u8; BLOCK_SIZE]));
            Ok::<u64, ()>(7000)
        })
        .unwrap();
    assert!(evicted);

    // 2. upsert_ram_or_disk executes on_existing_disk outside the shard spinlock
    let upserted = map
        .upsert_ram_or_disk(1, &[0x22u8; BLOCK_SIZE], |lba, _data| {
            assert_eq!(lba, 7000);
            let mut snap = [0u8; BLOCK_SIZE];
            assert_eq!(map.lookup_copy(1, &mut snap), Some(Ok(7000)));
            map.insert(100, CacheSlot::new_ram(&[0xAAu8; BLOCK_SIZE]));
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(upserted, Some(false));

    // 3. update_existing_partial executes disk_reader & disk_writer outside the shard spinlock
    let partial_ok = map
        .update_existing_partial(
            1,
            0,
            &[0x33u8; 512],
            |lba, dst| {
                assert_eq!(lba, 7000);
                let mut snap = [0u8; BLOCK_SIZE];
                assert_eq!(map.lookup_copy(1, &mut snap), Some(Ok(7000)));
                dst.fill(0x22);
                Ok::<(), ()>(())
            },
            |lba, src| {
                assert_eq!(lba, 7000);
                assert_eq!(&src[0..512], &[0x33u8; 512]);
                let mut snap = [0u8; BLOCK_SIZE];
                assert_eq!(map.lookup_copy(1, &mut snap), Some(Ok(7000)));
                Ok::<(), ()>(())
            },
        )
        .unwrap();
    assert!(partial_ok);

    // 4. commit_range executes on_block outside the shard spinlock
    let (committed, _, _, freed_lbas) = map
        .commit_range(1, 2, |key, _slot| {
            let mut snap = [0u8; BLOCK_SIZE];
            assert_eq!(map.lookup_copy(key, &mut snap), Some(Ok(7000)));
            map.insert(101, CacheSlot::new_ram(&[0xBBu8; BLOCK_SIZE]));
            Ok::<(), ()>(())
        })
        .unwrap();
    assert_eq!(committed, 1);
    assert_eq!(freed_lbas, vec![7000]);
    assert_eq!(map.len(), 3); // blocks 99, 100, 101 remain intact
}

#[test]
#[allow(deprecated)]
fn test_radix_tree_overwrites_retire_leaves_and_entry_device_object_abi() {
    use openuwf_driver::entry::DEVICE_OBJECT;
    use openuwf_driver::radix::{CacheSlot, RadixTree, BLOCK_SIZE};

    // 1. Overwriting existing leaves retires old leaves via SMR rather than in-place mutation
    let mut tree = RadixTree::new();
    for pass in 0..8u8 {
        let data = [pass; BLOCK_SIZE];
        tree.insert_concurrent(0, CacheSlot::new_ram(&data))
            .unwrap();
        tree.insert_concurrent(1000, CacheSlot::new_ram(&data))
            .unwrap();
    }
    assert_eq!(tree.dirty_count(), 2);
    assert!(tree.reclaimed_retired_count() >= 14);
    assert_eq!(tree.pending_retired_count(), 0);
    assert_eq!(tree.get(0).unwrap().unwrap().ram_data().unwrap()[0], 7);
    assert_eq!(tree.get(1000).unwrap().unwrap().ram_data().unwrap()[0], 7);
    tree.clear();

    // 2. Verify Windows x64 wdm.h DEVICE_OBJECT field offsets
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, r#type), 0x00);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, size), 0x02);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, reference_count), 0x04);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, driver_object), 0x08);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, device_extension), 0x40);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, device_type), 0x48);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, stack_size), 0x4C);
    }
}
