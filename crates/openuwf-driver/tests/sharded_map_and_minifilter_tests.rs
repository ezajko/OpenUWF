//! Sharded EX_SPIN_LOCK Map, Tier 1->2 Eviction, & FltMgr Minifilter Tests (TDD)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;
use std::sync::Arc;
use std::thread;

use openuwf_driver::cache::{OverlayCache, OverlayThresholdState};
use openuwf_driver::minifilter::{MinifilterDecision, MinifilterExclusionTable};
use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
use openuwf_driver::sharded_map::ShardedOverlayMap;
use openuwf_protocol::ioctl::{OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC};

#[test]
fn test_sharded_map_concurrent_readers_and_writers() {
    let map = Arc::new(ShardedOverlayMap::new(64));

    // Pre-populate 100 blocks
    for idx in 0..100u64 {
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (idx & 0xFF) as u8;
        map.insert(idx, CacheSlot::new_ram(&data));
    }
    assert_eq!(map.len(), 100);
    assert!(map.metadata_bytes() > 0);

    let mut handles = Vec::new();

    // 4 concurrent reader threads
    for _ in 0..4 {
        let m = map.clone();
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; BLOCK_SIZE];
            for idx in 0..200u64 {
                let _ = m.lookup_copy(idx, &mut buf);
            }
        }));
    }

    // 2 concurrent writer threads updating and inserting across shards
    for t in 0..2u64 {
        let m = map.clone();
        handles.push(thread::spawn(move || {
            for i in 0..100u64 {
                let key = 100 + (t * 100) + i;
                let mut data = [0u8; BLOCK_SIZE];
                data[0] = (key & 0xFF) as u8;
                let existing = m
                    .upsert_ram_or_disk(key, &data, |_, _| Ok::<(), ()>(()))
                    .unwrap();
                if existing.is_none() {
                    m.insert(key, CacheSlot::new_ram(&data));
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(map.len(), 300);
    map.clear();
    assert_eq!(map.len(), 0);
    assert_eq!(map.metadata_bytes(), 0);
}

#[test]
fn test_overlay_cache_active_tier1_to_tier2_eviction_and_thresholds() {
    let mut cache = OverlayCache::new(4096, 8192, 50, 90);
    let swap_req = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: 3 * BLOCK_SIZE as u64,
        extents: [
            OuwfSwapExtentDescriptor {
                virtual_block_start: 0,
                physical_lba: 50_000,
                block_count: 3,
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
    assert_eq!(cache.threshold_state(), OverlayThresholdState::Normal);

    let mut disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    let b0 = [0xAAu8; BLOCK_SIZE];
    cache.write_block(10, &b0, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.tier2_used_bytes(), 0);

    // Evict block 10 from Tier 1 RAM to Tier 2 Disk
    let evicted = cache
        .evict_tier1_block_to_tier2(|lba, data| {
            disk.insert(lba, *data);
            Ok(())
        })
        .unwrap();
    assert!(evicted);
    assert_eq!(cache.tier1_used_bytes(), 0);
    assert_eq!(cache.tier2_used_bytes(), 4096);

    // Write another block into freed Tier 1 RAM -> 8192 / 16384 = 50% (Warning)
    let b1 = [0xBBu8; BLOCK_SIZE];
    cache.write_block(11, &b1, |_, _| Ok(())).unwrap();
    assert_eq!(cache.tier1_used_bytes(), 4096);
    assert_eq!(cache.threshold_state(), OverlayThresholdState::Warning);
}

#[test]
fn test_minifilter_exclusions_and_swap_self_protection() {
    let mut table = MinifilterExclusionTable::new();
    table.set_protected_swap_path(r"C:\openuwf_swap.bin");

    assert!(table.add_exclusion(r"C:\Data\Logs\"));
    assert!(table.add_exclusion(r"C:\ProgramData\OpenUWF\config.toml"));
    // Duplicate ignored
    assert!(!table.add_exclusion(r"c:/data/logs"));

    // Directory prefix & case-insensitive matching
    assert_eq!(
        table.evaluate_path(r"C:\data\logs\app.log", true),
        MinifilterDecision::Passthrough
    );
    assert_eq!(
        table.evaluate_path(r"C:\ProgramData\OpenUWF\config.toml", true),
        MinifilterDecision::Passthrough
    );
    // Sibling prefix must NOT match directory exclusion
    assert_eq!(
        table.evaluate_path(r"C:\Data\LogsBackup\app.log", true),
        MinifilterDecision::Protected
    );
    // Normal protected path
    assert_eq!(
        table.evaluate_path(r"C:\Users\Student\Desktop\notes.txt", true),
        MinifilterDecision::Protected
    );
    // Swap file modification/defrag blocked
    assert_eq!(
        table.evaluate_path(r"c:\openuwf_swap.bin", true),
        MinifilterDecision::DenySwapTamper
    );

    // Live commit tracking
    table
        .record_commit_file(r"C:\Windows\System32\drivers\etc\hosts")
        .unwrap();
    table.record_commit_deletion(r"C:\Temp\stale.tmp").unwrap();
    assert_eq!(table.committed_files().len(), 1);
    assert_eq!(table.committed_deletions().len(), 1);
}
