//! Sharded EX_SPIN_LOCK Map Concurrency & Lock-Free I/O Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use openuwf_driver::radix::{CacheSlot, BLOCK_SIZE};
use openuwf_driver::sharded_map::ShardedOverlayMap;

use crate::common::alloc_guard;

#[test]
fn test_sharded_map_concurrent_readers_and_writers() {
    let _guard = alloc_guard();

    let map = Arc::new(ShardedOverlayMap::new(64));

    for idx in 0..100u64 {
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (idx & 0xFF) as u8;
        map.insert(idx, CacheSlot::new_ram(&data));
    }
    assert_eq!(map.len(), 100);
    assert!(map.metadata_bytes() > 0);

    let mut handles = Vec::new();

    for _ in 0..4 {
        let m = map.clone();
        handles.push(thread::spawn(move || {
            let mut buf = [0u8; BLOCK_SIZE];
            for idx in 0..200u64 {
                let _ = m.lookup_copy(idx, &mut buf);
            }
        }));
    }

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
fn test_sharded_map_raii_guard_releases_lock_on_panic() {
    let _guard = alloc_guard();

    let map = ShardedOverlayMap::new(4);
    map.insert(7, CacheSlot::new_disk(1234));

    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = map.upsert_ram_or_disk::<_, ()>(7, &[0u8; BLOCK_SIZE], |_, _| {
            panic!("simulated I/O panic inside closure");
        });
    }));
    assert!(res.is_err());

    let mut buf = [0u8; BLOCK_SIZE];
    assert_eq!(map.lookup_copy(7, &mut buf), Some(Ok(1234)));
}

#[test]
fn test_sharded_map_concurrent_clear_and_insert_no_lost_dirty_bits() {
    let _guard = alloc_guard();

    let map = Arc::new(ShardedOverlayMap::new(16));

    for _round in 0..20 {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for tid in 0..4u64 {
            let m = map.clone();
            let s = stop.clone();
            handles.push(thread::spawn(move || {
                let mut i = 0u64;
                while !s.load(Ordering::Relaxed) {
                    let blk = (tid * 1024) + ((i % 32) * 256);
                    m.insert(blk, CacheSlot::new_ram(&[0x3Cu8; BLOCK_SIZE]));
                    i += 1;
                }
            }));
        }

        let clear_map = map.clone();
        let clear_stop = stop.clone();
        let clearer = thread::spawn(move || {
            for _ in 0..10 {
                clear_map.clear();
                thread::yield_now();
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
    let _guard = alloc_guard();

    let map = Arc::new(ShardedOverlayMap::new(8));
    map.insert(42, CacheSlot::new_ram(&[0x11u8; BLOCK_SIZE]));
    let swap_store: Arc<Mutex<HashMap<u64, [u8; BLOCK_SIZE]>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let m_left = map.clone();
    let s_left = swap_store.clone();
    let t_left = thread::spawn(move || {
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
    let t_right = thread::spawn(move || {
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
    let t_evict = thread::spawn(move || {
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
}

#[test]
fn test_sharded_map_never_holds_spinlocks_during_io_callbacks() {
    let _guard = alloc_guard();

    let map = ShardedOverlayMap::new(1);
    map.insert(1, CacheSlot::new_ram(&[0x11u8; BLOCK_SIZE]));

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
    assert_eq!(map.len(), 3);
}
