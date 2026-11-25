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
