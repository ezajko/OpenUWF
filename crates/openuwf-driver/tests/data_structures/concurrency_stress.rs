//! Randomized Differential Oracle & Multi-Core Concurrency Stress Tests
//!
//! Compares `OverlayCache` + `ShardedOverlayMap` (Tier 1 RAM, Tier 2 Swap, TRIM/UNMAP,
//! commit flushing, and injected disk I/O errors) against a `BTreeMap` ground-truth oracle.
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::thread;

use openuwf_driver::cache::{CacheError, CacheLookup, OverlayCache};
use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
use openuwf_driver::sharded_map::ShardedOverlayMap;
use openuwf_protocol::ioctl::{OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC};

use crate::common::alloc_guard;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

fn fill_pattern_block(seed: u64) -> [u8; BLOCK_SIZE] {
    let mut out = [0u8; BLOCK_SIZE];
    for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let word = seed.wrapping_add((idx as u64).wrapping_mul(0x517C_C1B7_2722_0A95));
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn assert_oracle_parity(
    cache: &OverlayCache,
    oracle: &BTreeMap<u64, [u8; BLOCK_SIZE]>,
    swap_disk: &HashMap<u64, [u8; BLOCK_SIZE]>,
    key_space: u64,
    step: usize,
) {
    assert_eq!(
        cache.used_bytes(),
        (oracle.len() as u64) * (BLOCK_SIZE as u64),
        "used_bytes drift at step {step}"
    );
    assert_eq!(
        cache.tier1_used_bytes() + cache.tier2_used_bytes(),
        cache.used_bytes(),
        "tier accounting mismatch at step {step}"
    );
    if cache.is_block_range_clean(0, key_space - 1) {
        assert!(
            oracle.is_empty(),
            "dirty_bitmap reported false-clean at step {step}"
        );
    }

    let mut actual = [0u8; BLOCK_SIZE];
    for blk in 0..key_space {
        let lookup = cache
            .read_block(blk, &mut actual, |lba, dst| {
                let src = swap_disk.get(&lba).ok_or(CacheError::DiskIoFailed)?;
                *dst = *src;
                Ok(())
            })
            .expect("oracle parity swap read");

        match oracle.get(&blk) {
            Some(expected) => {
                assert!(
                    matches!(lookup, CacheLookup::HitRam | CacheLookup::HitDisk { .. }),
                    "block {blk} present in oracle missing from cache at step {step}"
                );
                assert_eq!(
                    &actual, expected,
                    "block {blk} payload mismatch with oracle at step {step}"
                );
            }
            None => {
                assert_eq!(
                    lookup,
                    CacheLookup::Miss,
                    "block {blk} absent from oracle still cached at step {step}"
                );
            }
        }
    }
}

#[test]
fn test_overlay_cache_randomized_differential_oracle_with_trim_and_io_faults() {
    let _guard = alloc_guard();

    const KEY_SPACE: u64 = 48;
    const TIER1_BLOCKS: u64 = 8;
    const TIER2_BLOCKS: u64 = 24;

    let mut cache = OverlayCache::new(
        TIER1_BLOCKS * BLOCK_SIZE as u64,
        TIER2_BLOCKS * BLOCK_SIZE as u64,
        80,
        92,
    );
    let mut extents = [OuwfSwapExtentDescriptor::default(); 16];
    // Total 25 blocks (block 0 reserved for superblock -> 24 allocatable Tier 2 blocks)
    extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start: 0,
        physical_lba: 200_000,
        block_count: TIER2_BLOCKS + 1,
    };
    cache.configure_swap(&OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: (TIER2_BLOCKS + 1) * BLOCK_SIZE as u64,
        extents,
    });

    let mut oracle: BTreeMap<u64, [u8; BLOCK_SIZE]> = BTreeMap::new();
    let mut base_disk: BTreeMap<u64, [u8; BLOCK_SIZE]> = BTreeMap::new();
    for blk in 0..KEY_SPACE {
        base_disk.insert(blk, fill_pattern_block(0xB45E_0000u64 + blk));
    }
    let swap_disk: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>> = RefCell::new(HashMap::new());

    let mut rng = SplitMix64(0x0DE1_A77E_2026_1125);

    for step in 0..800usize {
        let op = rng.next_range(100);
        if op < 40 {
            // 1. write_block (with 1-in-8 swap disk write fault injection)
            let blk = rng.next_range(KEY_SPACE);
            let new_data = fill_pattern_block(rng.next_u64());
            let fail_write = rng.next_range(8) == 0;

            let res = cache.write_block(blk, &new_data, |lba, buf| {
                if fail_write {
                    return Err(CacheError::DiskIoFailed);
                }
                swap_disk.borrow_mut().insert(lba, *buf);
                Ok(())
            });

            if res.is_ok() {
                oracle.insert(blk, new_data);
            } else {
                // Failed write or capacity exhausted MUST leave existing block state untouched.
                let mut probe = [0u8; BLOCK_SIZE];
                let lk = cache
                    .read_block(blk, &mut probe, |lba, dst| {
                        *dst = *swap_disk
                            .borrow()
                            .get(&lba)
                            .ok_or(CacheError::DiskIoFailed)?;
                        Ok(())
                    })
                    .unwrap();
                match oracle.get(&blk) {
                    Some(prev) => {
                        assert_ne!(lk, CacheLookup::Miss);
                        assert_eq!(&probe, prev);
                    }
                    None => assert_eq!(lk, CacheLookup::Miss),
                }
            }
        } else if op < 65 {
            // 2. write_partial (sub-4KB unaligned updates + occasional fault injection)
            let blk = rng.next_range(KEY_SPACE);
            let offset = rng.next_range(BLOCK_SIZE as u64 - 64) as usize;
            let len = (rng.next_range(64) + 1) as usize;
            let patch = vec![(rng.next_u64() & 0xFF) as u8; len];
            let fail_swap = rng.next_range(10) == 0;

            let res = cache.write_partial(
                blk,
                offset,
                &patch,
                |b, dst| {
                    *dst = *base_disk.get(&b).ok_or(CacheError::BaseFetchFailed)?;
                    Ok(())
                },
                |lba, buf| {
                    if fail_swap {
                        return Err(CacheError::DiskIoFailed);
                    }
                    swap_disk.borrow_mut().insert(lba, *buf);
                    Ok(())
                },
                |lba, dst| {
                    *dst = *swap_disk
                        .borrow()
                        .get(&lba)
                        .ok_or(CacheError::DiskIoFailed)?;
                    Ok(())
                },
            );

            if res.is_ok() {
                let entry = oracle
                    .entry(blk)
                    .or_insert_with(|| *base_disk.get(&blk).unwrap());
                entry[offset..offset + len].copy_from_slice(&patch);
            }
        } else if op < 78 {
            // 3. evict_tier1_block_to_tier2 (including DiskIoFailed rollback!)
            let fail_evict = rng.next_range(5) == 0;
            let before = oracle.clone();
            let _ = cache.evict_tier1_block_to_tier2(|lba, buf| {
                if fail_evict {
                    return Err(CacheError::DiskIoFailed);
                }
                swap_disk.borrow_mut().insert(lba, *buf);
                Ok(())
            });
            assert_eq!(oracle, before);
        } else if op < 90 {
            // 4. reclaim_block_range (TRIM/UNMAP)
            let a = rng.next_range(KEY_SPACE);
            let b = (a + rng.next_range(6) + 1).min(KEY_SPACE);
            let expected_reclaimed = oracle.range(a..b).count();
            let actual_reclaimed = cache.reclaim_block_range(a, b);
            assert_eq!(actual_reclaimed, expected_reclaimed);
            for k in a..b {
                oracle.remove(&k);
                let mut probe = [0u8; BLOCK_SIZE];
                assert_eq!(
                    cache
                        .read_block(k, &mut probe, |_, _| Err(CacheError::DiskIoFailed))
                        .unwrap(),
                    CacheLookup::Miss
                );
            }
        } else {
            // 5. commit_block_range (flush to base_disk with occasional fault on 2nd block)
            let a = rng.next_range(KEY_SPACE);
            let b = (a + rng.next_range(8) + 1).min(KEY_SPACE);
            let fail_after_first = rng.next_range(4) == 0;
            let mut committed_keys = Vec::new();
            let mut seen_writes = 0usize;

            let _ = cache.commit_block_range(
                a,
                b,
                |blk_idx, buf| {
                    seen_writes += 1;
                    if fail_after_first && seen_writes == 2 {
                        return Err(CacheError::DiskIoFailed);
                    }
                    base_disk.insert(blk_idx, *buf);
                    committed_keys.push(blk_idx);
                    Ok(())
                },
                |lba, dst| {
                    *dst = *swap_disk
                        .borrow()
                        .get(&lba)
                        .ok_or(CacheError::DiskIoFailed)?;
                    Ok(())
                },
            );

            for k in committed_keys {
                oracle.remove(&k);
            }
        }

        if step % 25 == 0 {
            assert_oracle_parity(&cache, &oracle, &swap_disk.borrow(), KEY_SPACE, step);
        }
    }

    assert_oracle_parity(&cache, &oracle, &swap_disk.borrow(), KEY_SPACE, 800);

    cache.rollback();
    assert_eq!(cache.used_bytes(), 0);
    assert!(cache.is_block_range_clean(0, KEY_SPACE - 1));
}

#[test]
fn test_sharded_map_multithreaded_lookup_upsert_evict_reclaim_stress() {
    let _guard = alloc_guard();

    let map = Arc::new(ShardedOverlayMap::new(16));
    let backing_swap = Arc::new(Mutex::new(HashMap::<u64, [u8; BLOCK_SIZE]>::new()));

    let mut handles = Vec::new();

    // Writers performing upsert, insert, Tier 1->2 eviction (lock-free callback), and range reclaim.
    for tid in 0..3u64 {
        let m = Arc::clone(&map);
        let swap = Arc::clone(&backing_swap);
        handles.push(thread::spawn(move || {
            for iter in 0..80u64 {
                let key = (iter * 7 + tid * 13) % 64;
                let data = fill_pattern_block(tid * 1000 + iter);

                let existing = m
                    .upsert_ram_or_disk(key, &data, |lba, buf| {
                        swap.lock().unwrap().insert(lba, *buf);
                        Ok::<(), ()>(())
                    })
                    .unwrap();
                if existing.is_none() {
                    m.insert(key, CacheSlot::new_ram(&data));
                }

                if iter % 4 == 0 {
                    let _ = m.evict_one_tier1_to_tier2(|blk, buf| {
                        let lba = 50_000 + blk * 8;
                        swap.lock().unwrap().insert(lba, *buf);
                        Ok::<u64, ()>(lba)
                    });
                }

                if iter % 15 == 0 {
                    let start = (tid * 16) % 48;
                    let _ = m.reclaim_range(start, start + 4);
                }
            }
        }));
    }

    // Readers verifying copy/disk lookups never panic or observe torn slots under concurrent mutations.
    for _ in 0..3 {
        let m = Arc::clone(&map);
        let swap = Arc::clone(&backing_swap);
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; BLOCK_SIZE];
            for step in 0..160u64 {
                let key = step % 64;
                if let Some(Ok(lba)) = m.lookup_copy(key, &mut buf) {
                    assert!(swap.lock().unwrap().contains_key(&lba));
                }
                let _ = m.is_block_range_clean(key, key);
            }
        }));
    }

    for h in handles {
        h.join().expect("sharded map stress thread panicked");
    }

    map.clear();
    assert_eq!(map.len(), 0);
    assert_eq!(map.metadata_bytes(), 0);
}
