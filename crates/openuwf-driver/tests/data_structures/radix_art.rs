#![allow(deprecated)]
//! Arctic Lock-Free Adaptive Radix Tree Tests (Spec 07 / ADR-009)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use openuwf_driver::radix::{
    ArtLeaf, AtomicTaggedPtr, CacheSlot, RadixTree, ALLOCATED_NONPAGED_BYTES, BLOCK_SIZE,
};

use crate::common::alloc_guard;

#[test]
fn test_atomic_tagged_ptr_tagging_and_roundtrip() {
    let _guard = alloc_guard();

    let initial_data = [0xAAu8; BLOCK_SIZE];
    let slot = CacheSlot::new_ram(&initial_data);
    let leaf = Box::new(ArtLeaf {
        block_index: 0x1234_5678,
        slot,
    });

    let raw_leaf_ptr = Box::into_raw(leaf);
    let tagged = AtomicTaggedPtr::new_leaf(raw_leaf_ptr);

    assert!(tagged.is_leaf(Ordering::Relaxed));
    assert!(!tagged.is_frozen(Ordering::Relaxed));
    assert!(!tagged.is_deleted(Ordering::Relaxed));
    assert!(!tagged.is_null(Ordering::Relaxed));
    assert_eq!(tagged.ptr::<ArtLeaf>(Ordering::Relaxed), raw_leaf_ptr);

    tagged.set_frozen(Ordering::SeqCst);
    assert!(tagged.is_frozen(Ordering::Relaxed));
    assert!(tagged.is_leaf(Ordering::Relaxed));
    assert_eq!(tagged.ptr::<ArtLeaf>(Ordering::Relaxed), raw_leaf_ptr);

    // SAFETY:
    // 1. Pointer Validity: `raw_leaf_ptr` was allocated above via `Box::into_raw`.
    // 2. Alignment: `ArtLeaf` alignment is preserved across tag/untag roundtrip.
    // 3. Thread Synchronization: Local to this unit test, no other references exist.
    // 4. Memory Ownership: Retakes ownership once to drop the test `ArtLeaf`.
    unsafe {
        drop(Box::from_raw(raw_leaf_ptr));
    }
}

#[test]
fn test_arctic_single_leaf_insertion_and_lookup() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();
    let block_idx = 0x0000_1234_5678_9ABC;

    assert!(tree.get(block_idx).unwrap().is_none());

    let mut data = [0u8; BLOCK_SIZE];
    data[0] = 0xDE;
    data[1] = 0xAD;
    data[2] = 0xBE;
    data[3] = 0xEF;

    let slot = CacheSlot::new_ram(&data);
    tree.insert(block_idx, slot).unwrap();

    let retrieved = tree.get(block_idx).unwrap();
    assert!(retrieved.is_some());
    let cached = retrieved.unwrap();
    assert_eq!(cached.ram_data().unwrap()[0..4], [0xDE, 0xAD, 0xBE, 0xEF]);

    assert!(tree.get(block_idx + 1).unwrap().is_none());
    assert!(tree.get(0).unwrap().is_none());
}

#[test]
fn test_arctic_node4_to_node16_adaptation() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();
    let base_block = 0x0000_0000_1000_0000;

    for i in 0..4u64 {
        let block_idx = base_block + i;
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (i + 1) as u8;
        tree.insert(block_idx, CacheSlot::new_ram(&data)).unwrap();
    }

    assert_eq!(tree.dirty_count(), 4);
    for i in 0..4u64 {
        let block_idx = base_block + i;
        let slot = tree
            .get(block_idx)
            .unwrap()
            .expect("key should exist in Node4");
        assert_eq!(slot.ram_data().unwrap()[0], (i + 1) as u8);
    }

    let block_5 = base_block + 4;
    let mut data5 = [0u8; BLOCK_SIZE];
    data5[0] = 5;
    tree.insert(block_5, CacheSlot::new_ram(&data5)).unwrap();

    assert_eq!(tree.dirty_count(), 5);
    for i in 0..5u64 {
        let block_idx = base_block + i;
        let slot = tree
            .get(block_idx)
            .unwrap()
            .expect("key should exist in Node16");
        assert_eq!(slot.ram_data().unwrap()[0], (i + 1) as u8);
    }
}

#[test]
fn test_arctic_node16_to_node48_adaptation() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();
    let base_block = 0x0000_0000_2000_0000;

    for i in 0..16u64 {
        let block_idx = base_block + i;
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (i + 1) as u8;
        tree.insert(block_idx, CacheSlot::new_ram(&data)).unwrap();
    }
    assert_eq!(tree.dirty_count(), 16);

    let block_17 = base_block + 16;
    let mut data17 = [0u8; BLOCK_SIZE];
    data17[0] = 17;
    tree.insert(block_17, CacheSlot::new_ram(&data17)).unwrap();

    assert_eq!(tree.dirty_count(), 17);
    for i in 0..17u64 {
        let block_idx = base_block + i;
        let slot = tree
            .get(block_idx)
            .unwrap()
            .expect("key should exist in Node48");
        assert_eq!(slot.ram_data().unwrap()[0], (i + 1) as u8);
    }
}

#[test]
fn test_arctic_node48_to_node256_adaptation() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();
    let base_block = 0x0000_0000_3000_0000;

    for i in 0..48u64 {
        let block_idx = base_block + i;
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (i % 250) as u8;
        tree.insert(block_idx, CacheSlot::new_ram(&data)).unwrap();
    }
    assert_eq!(tree.dirty_count(), 48);

    let block_49 = base_block + 48;
    let mut data49 = [0u8; BLOCK_SIZE];
    data49[0] = 49;
    tree.insert(block_49, CacheSlot::new_ram(&data49)).unwrap();

    assert_eq!(tree.dirty_count(), 49);
    for i in 0..49u64 {
        let block_idx = base_block + i;
        let slot = tree
            .get(block_idx)
            .unwrap()
            .expect("key should exist in Node256");
        let expected = if i == 48 { 49 } else { (i % 250) as u8 };
        assert_eq!(slot.ram_data().unwrap()[0], expected);
    }
}

#[test]
fn test_arctic_path_compression_and_split() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();

    let key1 = 0x1000_0000_0000_0001;
    let key2 = 0x1000_0000_0000_0002;

    let mut data1 = [0u8; BLOCK_SIZE];
    data1[0] = 0x11;
    let mut data2 = [0u8; BLOCK_SIZE];
    data2[0] = 0x22;

    tree.insert(key1, CacheSlot::new_ram(&data1)).unwrap();
    tree.insert(key2, CacheSlot::new_ram(&data2)).unwrap();

    assert_eq!(
        tree.get(key1).unwrap().unwrap().ram_data().unwrap()[0],
        0x11
    );
    assert_eq!(
        tree.get(key2).unwrap().unwrap().ram_data().unwrap()[0],
        0x22
    );

    let key3 = 0x2000_0000_0000_0001;
    let mut data3 = [0u8; BLOCK_SIZE];
    data3[0] = 0x33;
    tree.insert(key3, CacheSlot::new_ram(&data3)).unwrap();

    assert_eq!(
        tree.get(key1).unwrap().unwrap().ram_data().unwrap()[0],
        0x11
    );
    assert_eq!(
        tree.get(key2).unwrap().unwrap().ram_data().unwrap()[0],
        0x22
    );
    assert_eq!(
        tree.get(key3).unwrap().unwrap().ram_data().unwrap()[0],
        0x33
    );
}

#[test]
fn test_arctic_sparse_64bit_lba_indexing() {
    let _guard = alloc_guard();

    let mut tree = RadixTree::new();

    let extreme_keys = [
        0u64,
        1u64,
        0x0000_0000_FFFF_FFFFu64,
        0x0000_FFFF_0000_0000u64,
        0x7FFF_FFFF_FFFF_FFFFu64,
        u64::MAX - 100,
        u64::MAX,
    ];

    for (idx, &k) in extreme_keys.iter().enumerate() {
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (idx + 10) as u8;
        tree.insert(k, CacheSlot::new_ram(&data)).unwrap();
    }

    assert_eq!(tree.dirty_count(), extreme_keys.len());

    for (idx, &k) in extreme_keys.iter().enumerate() {
        let slot = tree.get(k).unwrap().unwrap();
        assert_eq!(slot.ram_data().unwrap()[0], (idx + 10) as u8);
    }
}

#[test]
fn test_arctic_instant_rollback_and_zero_memory_leak() {
    let _guard = alloc_guard();

    let before_alloc = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
    {
        let mut tree = RadixTree::new();
        for i in 0..50u64 {
            let mut data = [0u8; BLOCK_SIZE];
            data[0] = (i & 0xFF) as u8;
            tree.insert(i * 100, CacheSlot::new_ram(&data)).unwrap();
        }

        assert_eq!(tree.dirty_count(), 50);
        let during_alloc = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
        assert!(during_alloc > before_alloc);

        tree.clear();
        assert_eq!(tree.dirty_count(), 0);
        assert!(tree.get(0).unwrap().is_none());
    }

    let after_alloc = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
    assert_eq!(
        after_alloc, before_alloc,
        "Allocated non-paged memory must return to baseline after rollback"
    );
}

#[test]
fn test_arctic_concurrent_readers_during_node_freezing() {
    let _guard = alloc_guard();

    let tree = Arc::new(RadixTree::new());

    for i in 0..20u64 {
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (i + 1) as u8;
        tree.insert_concurrent(i, CacheSlot::new_ram(&data))
            .unwrap();
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(std::sync::Barrier::new(5));
    let mut reader_handles = Vec::new();
    for _thread_id in 0..4 {
        let tree_clone = Arc::clone(&tree);
        let stop_clone = Arc::clone(&stop_flag);
        let barrier_clone = Arc::clone(&start_barrier);
        reader_handles.push(thread::spawn(move || {
            barrier_clone.wait();
            let mut reads = 0;
            while !stop_clone.load(Ordering::Relaxed) || reads <= 10 {
                let target_key = (reads % 20) as u64;
                if let Ok(Some(slot)) = tree_clone.get(target_key) {
                    let byte = slot.ram_data().unwrap()[0];
                    assert_eq!(byte, (target_key + 1) as u8);
                }
                reads += 1;
            }
            reads
        }));
    }

    let tree_writer = Arc::clone(&tree);
    let writer_barrier = Arc::clone(&start_barrier);
    let writer_handle = thread::spawn(move || {
        writer_barrier.wait();
        for i in 20..100u64 {
            let mut data = [0u8; BLOCK_SIZE];
            data[0] = (i + 1) as u8;
            tree_writer
                .insert_concurrent(i, CacheSlot::new_ram(&data))
                .unwrap();
            std::thread::yield_now();
        }
    });

    writer_handle.join().unwrap();
    stop_flag.store(true, Ordering::Relaxed);

    for h in reader_handles {
        let reads = h.join().unwrap();
        assert!(
            reads > 10,
            "Reader must have executed multiple wait-free reads"
        );
    }

    assert_eq!(tree.dirty_count(), 100);
    for i in 0..100u64 {
        let slot = tree.get(i).unwrap().expect("all keys must be intact");
        assert_eq!(slot.ram_data().unwrap()[0], (i + 1) as u8);
    }
}

#[test]
fn test_radix_tree_concurrent_readers_with_deferred_reclamation() {
    let _guard = alloc_guard();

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
    tree.insert_concurrent(300, CacheSlot::new_ram(&[0xEE; BLOCK_SIZE]))
        .unwrap();
    assert_eq!(tree.pending_retired_count(), 0);
    assert!(tree.reclaimed_retired_count() > 0);
}

#[test]
fn test_radix_tree_overwrites_retire_leaves_and_random_oracle() {
    let _guard = alloc_guard();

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

    let mut prng: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || {
        prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
        prng
    };
    let mut map_oracle: BTreeMap<u64, u8> = BTreeMap::new();
    for _ in 0..800 {
        let key = next_u64() % 200;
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
