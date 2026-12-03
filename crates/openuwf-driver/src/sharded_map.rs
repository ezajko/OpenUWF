//! Sharded EX_SPIN_LOCK + LOOKASIDE_LIST_EX 64-Bit LBA Overlay Index (Revised ADR-009)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Replaces custom SMR/SIMD ART with a DISPATCH_LEVEL-safe sharded map:
//! - Concurrent shared readers (`ExAcquireSpinLockShared` semantics)
//! - Exclusive shard writers (`ExAcquireSpinLockExclusive` semantics)
//! - Bounded slab/metadata accounting (`LOOKASIDE_LIST_EX` model)
//! - Zero raw-pointer UAF hazards and zero unguarded kernel SIMD

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering};

use crate::radix::{CacheSlot, SlotLocation, BLOCK_SIZE};

/// Default shard count (power of 2) for multi-core DISPATCH_LEVEL scaling.
pub const DEFAULT_SHARD_COUNT: usize = 64;

/// Default blocks per dirty-region bitmap bit (256 * 4 KiB = 1 MiB per region).
pub const DEFAULT_DIRTY_REGION_BLOCKS: u64 = 256;

/// Default 64-bit word count for the coarse dirty-region bitmap (4096 * 64 * 1 MiB = 256 GiB).
pub const DEFAULT_DIRTY_BITMAP_WORDS: usize = 4096;

/// Estimated per-entry BTree/index metadata overhead in non-paged pool bytes.
pub const ENTRY_METADATA_BYTES: usize = 64;

/// Reader-writer spinlock modeling Windows `EX_SPIN_LOCK` (`DISPATCH_LEVEL` safe).
///
/// Positive values indicate active shared readers; `-1` indicates an exclusive writer.
pub struct KernelExSpinLock {
    state: AtomicIsize,
}

impl Default for KernelExSpinLock {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelExSpinLock {
    pub const fn new() -> Self {
        Self {
            state: AtomicIsize::new(0),
        }
    }

    pub fn acquire_shared(&self) {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur >= 0
                && self
                    .state
                    .compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
    }

    pub fn release_shared(&self) {
        self.state.fetch_sub(1, Ordering::Release);
    }

    pub fn acquire_exclusive(&self) {
        loop {
            if self
                .state
                .compare_exchange_weak(0, -1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
    }

    pub fn release_exclusive(&self) {
        self.state.store(0, Ordering::Release);
    }

    pub fn lock_shared(&self) -> SharedSpinGuard<'_> {
        self.acquire_shared();
        SharedSpinGuard { lock: self }
    }

    pub fn lock_exclusive(&self) -> ExclusiveSpinGuard<'_> {
        self.acquire_exclusive();
        ExclusiveSpinGuard { lock: self }
    }
}

pub struct SharedSpinGuard<'a> {
    lock: &'a KernelExSpinLock,
}

impl Drop for SharedSpinGuard<'_> {
    fn drop(&mut self) {
        self.lock.release_shared();
    }
}

pub struct ExclusiveSpinGuard<'a> {
    lock: &'a KernelExSpinLock,
}

impl Drop for ExclusiveSpinGuard<'_> {
    fn drop(&mut self) {
        self.lock.release_exclusive();
    }
}

struct OverlayShard {
    lock: KernelExSpinLock,
    entries: UnsafeCell<BTreeMap<u64, CacheSlot>>,
}

// SAFETY:
// 1. Pointer Validity: `entries` is owned inline by `OverlayShard`.
// 2. Alignment: `BTreeMap` is properly aligned within `OverlayShard`.
// 3. Thread Synchronization: Every access to `entries` is guarded by `KernelExSpinLock`
//    (shared for immutable reads, exclusive for mutations).
// 4. Memory Ownership: Owned and dropped by `OverlayShard` / `ShardedOverlayMap`.
unsafe impl Sync for OverlayShard {}
// SAFETY:
// 1. Pointer Validity: `OverlayShard` contains owned `BTreeMap` and `AtomicIsize`.
// 2. Alignment: Standard Rust `Send` invariants hold for `BTreeMap<u64, CacheSlot>`.
// 3. Thread Synchronization: Synchronization is enforced via `KernelExSpinLock`.
// 4. Memory Ownership: Transferred cleanly across threads.
unsafe impl Send for OverlayShard {}

impl OverlayShard {
    fn new() -> Self {
        Self {
            lock: KernelExSpinLock::new(),
            entries: UnsafeCell::new(BTreeMap::new()),
        }
    }
}

/// Unified slab & metadata accounting metrics (Revised ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OverlayPoolMetrics {
    pub tier1_block_count: usize,
    pub tier2_block_count: usize,
    pub tier1_data_bytes: u64,
    pub index_metadata_bytes: u64,
    pub lookaside_hits: u64,
    pub lookaside_misses: u64,
}

/// Coarse atomic dirty-region bitmap for lockless `IRP_MJ_READ` fast-path filtering (Spec 11).
///
/// Tracks dirty regions via modular bit indexing: false positives safely fall through to
/// `ShardedOverlayMap::lookup_copy`, while false negatives are impossible because bits are
/// cleared only on full `rollback()`.
pub struct DirtyRegionBitmap {
    blocks_per_region: u64,
    words: Vec<AtomicU64>,
}

impl Default for DirtyRegionBitmap {
    fn default() -> Self {
        Self::new(DEFAULT_DIRTY_REGION_BLOCKS, DEFAULT_DIRTY_BITMAP_WORDS)
    }
}

impl DirtyRegionBitmap {
    pub fn new(blocks_per_region: u64, word_count: usize) -> Self {
        let blocks = blocks_per_region.max(1);
        let count = word_count.max(1);
        let mut words = Vec::with_capacity(count);
        for _ in 0..count {
            words.push(AtomicU64::new(0));
        }
        Self {
            blocks_per_region: blocks,
            words,
        }
    }

    #[inline]
    fn word_and_mask(&self, region_index: u64) -> (usize, u64) {
        let total_bits = (self.words.len() as u64).saturating_mul(64);
        let bit_idx = (region_index % total_bits) as usize;
        (bit_idx / 64, 1u64 << (bit_idx % 64))
    }

    /// Marks the region containing `block_index` as dirty.
    #[inline]
    pub fn mark_block_dirty(&self, block_index: u64) {
        let region = block_index / self.blocks_per_region;
        let (word_idx, mask) = self.word_and_mask(region);
        self.words[word_idx].fetch_or(mask, Ordering::Release);
    }

    /// Returns `true` if the region containing `block_index` has been marked dirty.
    #[inline]
    pub fn is_block_region_dirty(&self, block_index: u64) -> bool {
        let region = block_index / self.blocks_per_region;
        let (word_idx, mask) = self.word_and_mask(region);
        (self.words[word_idx].load(Ordering::Acquire) & mask) != 0
    }

    /// Returns `true` if every region in `start_block..=end_block_inclusive` is guaranteed clean.
    pub fn is_range_clean(&self, start_block: u64, end_block_inclusive: u64) -> bool {
        if start_block > end_block_inclusive {
            return true;
        }
        let start_region = start_block / self.blocks_per_region;
        let end_region = end_block_inclusive / self.blocks_per_region;
        let max_regions = (self.words.len() as u64).saturating_mul(64);
        if end_region.saturating_sub(start_region) >= max_regions {
            return false;
        }
        for region in start_region..=end_region {
            let (word_idx, mask) = self.word_and_mask(region);
            if (self.words[word_idx].load(Ordering::Acquire) & mask) != 0 {
                return false;
            }
        }
        true
    }

    /// Clears all dirty-region bits on full volume rollback.
    pub fn clear(&self) {
        for word in &self.words {
            word.store(0, Ordering::Release);
        }
    }
}

/// Sharded 64-bit LBA Overlay Map guarded by `EX_SPIN_LOCK` per shard.
pub struct ShardedOverlayMap {
    shards: Vec<OverlayShard>,
    dirty_bitmap: DirtyRegionBitmap,
    total_entries: AtomicUsize,
    metadata_bytes: AtomicUsize,
    fifo_seq: AtomicUsize,
}

impl Default for ShardedOverlayMap {
    fn default() -> Self {
        Self::new(DEFAULT_SHARD_COUNT)
    }
}

impl ShardedOverlayMap {
    /// Creates a sharded map with `shard_count` shards (rounded up to at least 1).
    pub fn new(shard_count: usize) -> Self {
        let count = shard_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(OverlayShard::new());
        }
        Self {
            shards,
            dirty_bitmap: DirtyRegionBitmap::default(),
            total_entries: AtomicUsize::new(0),
            metadata_bytes: AtomicUsize::new(0),
            fifo_seq: AtomicUsize::new(0),
        }
    }

    /// Returns `true` if no region in `start_block..=end_block_inclusive` has ever been written.
    #[inline]
    pub fn is_block_range_clean(&self, start_block: u64, end_block_inclusive: u64) -> bool {
        self.dirty_bitmap
            .is_range_clean(start_block, end_block_inclusive)
    }

    #[inline]
    fn shard_for(&self, block_index: u64) -> &OverlayShard {
        // Mix bits via splitmix-style constant so sequential LBAs distribute evenly across shards.
        let mixed = block_index.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let idx = ((mixed ^ (mixed >> 32)) as usize) % self.shards.len();
        &self.shards[idx]
    }

    pub fn len(&self) -> usize {
        self.total_entries.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn metadata_bytes(&self) -> u64 {
        self.metadata_bytes.load(Ordering::Relaxed) as u64
    }

    /// Reads a block under a shared `EX_SPIN_LOCK` into `out_buf` (or returns Tier 2 physical LBA).
    pub fn lookup_copy(
        &self,
        block_index: u64,
        out_buf: &mut [u8; BLOCK_SIZE],
    ) -> Option<Result<u64, ()>> {
        let shard = self.shard_for(block_index);
        let _guard = shard.lock.lock_shared();
        // SAFETY:
        // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap` owned by `shard`.
        // 2. Alignment: `BTreeMap` is properly aligned.
        // 3. Thread Synchronization: `shard.lock` is held in shared mode via RAII guard (no concurrent writers).
        // 4. Memory Ownership: Shared immutable borrow ends before `_guard` drops.
        unsafe {
            let map = &*shard.entries.get();
            map.get(&block_index).map(|slot| match &slot.location {
                SlotLocation::Tier1Ram(ram) => {
                    out_buf.copy_from_slice(ram.as_ref());
                    Err(())
                }
                SlotLocation::Tier2Disk { physical_lba } => Ok(*physical_lba),
            })
        }
    }

    /// Updates an existing cached block in-place (`Tier1Ram` under exclusive shard lock;
    /// `Tier2Disk` executes `on_existing_disk` outside the spinlock so I/O never runs at `DISPATCH_LEVEL`).
    /// Returns `Ok(None)` if absent, or `Ok(Some(false))` if updated.
    pub fn upsert_ram_or_disk<F, E>(
        &self,
        block_index: u64,
        data: &[u8; BLOCK_SIZE],
        mut on_existing_disk: F,
    ) -> Result<Option<bool>, E>
    where
        F: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), E>,
    {
        let shard = self.shard_for(block_index);
        let pending_disk_lba = {
            let _guard = shard.lock.lock_exclusive();
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap` owned by `shard`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: `shard.lock` is held in exclusive mode via RAII guard.
            // 4. Memory Ownership: Mutable borrow ends before `_guard` drops.
            unsafe {
                let map = &mut *shard.entries.get();
                if let Some(existing) = map.get_mut(&block_index) {
                    existing.is_dirty = true;
                    existing.generation = existing.generation.wrapping_add(1);
                    match &mut existing.location {
                        SlotLocation::Tier1Ram(ram) => {
                            ram.copy_from_slice(data);
                            None
                        }
                        SlotLocation::Tier2Disk { physical_lba } => Some(*physical_lba),
                    }
                } else {
                    return Ok(None);
                }
            }
        };

        if let Some(lba) = pending_disk_lba {
            on_existing_disk(lba, data)?;
        }
        Ok(Some(false))
    }

    /// Applies a partial slice update to an existing cached block without holding spinlocks during disk I/O.
    ///
    /// - `Tier1Ram` updates occur directly in-place under an exclusive shard `EX_SPIN_LOCK`.
    /// - `Tier2Disk` snapshots `(physical_lba, generation)`, performs `disk_reader`/`disk_writer` outside
    ///   spinlocks, and commits/retries under the shard lock via generation CAS validation.
    pub fn update_existing_partial<R, W, E>(
        &self,
        block_index: u64,
        offset: usize,
        data: &[u8],
        mut disk_reader: R,
        mut disk_writer: W,
    ) -> Result<bool, E>
    where
        R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), E>,
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), E>,
    {
        let shard = self.shard_for(block_index);
        loop {
            let disk_snapshot = {
                let _guard = shard.lock.lock_exclusive();
                // SAFETY:
                // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap` owned by `shard`.
                // 2. Alignment: `BTreeMap` is properly aligned.
                // 3. Thread Synchronization: `shard.lock` is held in exclusive mode via RAII guard.
                // 4. Memory Ownership: Mutable borrow of `existing` ends before `_guard` drops.
                unsafe {
                    let map = &mut *shard.entries.get();
                    match map.get_mut(&block_index) {
                        Some(existing) => match &mut existing.location {
                            SlotLocation::Tier1Ram(ram) => {
                                ram[offset..offset + data.len()].copy_from_slice(data);
                                existing.is_dirty = true;
                                existing.generation = existing.generation.wrapping_add(1);
                                return Ok(true);
                            }
                            SlotLocation::Tier2Disk { physical_lba } => {
                                Some((*physical_lba, existing.generation))
                            }
                        },
                        None => return Ok(false),
                    }
                }
            };

            let Some((lba, observed_gen)) = disk_snapshot else {
                return Ok(false);
            };

            // Perform blocking Tier 2 read-modify-write outside any EX_SPIN_LOCK.
            let mut buf = [0u8; BLOCK_SIZE];
            disk_reader(lba, &mut buf)?;
            buf[offset..offset + data.len()].copy_from_slice(data);
            disk_writer(lba, &buf)?;

            // Verify slot was neither modified nor evicted/reclaimed while I/O was in flight.
            let _guard = shard.lock.lock_exclusive();
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap` owned by `shard`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: `shard.lock` is held in exclusive mode via RAII guard.
            // 4. Memory Ownership: Mutable borrow of `existing` ends before `_guard` drops.
            unsafe {
                let map = &mut *shard.entries.get();
                match map.get_mut(&block_index) {
                    Some(existing) => {
                        if matches!(existing.location, SlotLocation::Tier2Disk { physical_lba } if physical_lba == lba)
                            && existing.generation == observed_gen
                        {
                            existing.is_dirty = true;
                            existing.generation = existing.generation.wrapping_add(1);
                            return Ok(true);
                        }
                        // Slot changed concurrently during I/O; retry against the latest location/gen.
                    }
                    None => return Ok(false),
                }
            }
        }
    }

    /// Inserts a newly allocated `CacheSlot` under exclusive `EX_SPIN_LOCK`.
    pub fn insert(&self, block_index: u64, slot: CacheSlot) {
        let shard = self.shard_for(block_index);
        let inserted = {
            let _guard = shard.lock.lock_exclusive();
            self.dirty_bitmap.mark_block_dirty(block_index);
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: `shard.lock` is held in exclusive mode via RAII guard.
            // 4. Memory Ownership: Ownership of `slot` moves into `map`.
            unsafe {
                let map = &mut *shard.entries.get();
                map.insert(block_index, slot).is_none()
            }
        };

        if inserted {
            self.total_entries.fetch_add(1, Ordering::Relaxed);
            self.metadata_bytes
                .fetch_add(ENTRY_METADATA_BYTES, Ordering::Relaxed);
        }
    }

    /// Evicts one Tier 1 RAM block (scanning from rotating shard index) and converts it
    /// to a Tier 2 disk-backed slot via `spill_writer(block_index, data) -> Result<u64, E>`,
    /// executing `spill_writer` outside any shard spinlock and verifying generation CAS before swap.
    pub fn evict_one_tier1_to_tier2<W, E>(&self, mut spill_writer: W) -> Result<bool, E>
    where
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<u64, E>,
    {
        let start = self.fifo_seq.fetch_add(1, Ordering::Relaxed) % self.shards.len();
        for offset in 0..self.shards.len() {
            let shard = &self.shards[(start + offset) % self.shards.len()];
            let candidate = {
                let _guard = shard.lock.lock_shared();
                // SAFETY:
                // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
                // 2. Alignment: `BTreeMap` is properly aligned.
                // 3. Thread Synchronization: Shared `EX_SPIN_LOCK` held only while copying snapshot bytes.
                // 4. Memory Ownership: Copies 4 KB value out before releasing lock prior to I/O.
                unsafe {
                    let map = &*shard.entries.get();
                    map.iter().find_map(|(&key, slot)| match &slot.location {
                        SlotLocation::Tier1Ram(ram) => Some((key, *ram.as_ref(), slot.generation)),
                        SlotLocation::Tier2Disk { .. } => None,
                    })
                }
            };

            let Some((key, snap_bytes, snap_gen)) = candidate else {
                continue;
            };

            // Execute blocking Tier 2 spill write outside any EX_SPIN_LOCK.
            let swap_lba = spill_writer(key, &snap_bytes)?;

            let _guard = shard.lock.lock_exclusive();
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: Exclusive lock validates unchanged `generation` before transition.
            // 4. Memory Ownership: `spill_to_disk` releases the Tier 1 Box inside `CacheSlot`.
            unsafe {
                let map = &mut *shard.entries.get();
                if let Some(slot) = map.get_mut(&key) {
                    if slot.is_ram() && slot.generation == snap_gen {
                        slot.spill_to_disk(swap_lba);
                        return Ok(true);
                    }
                }
            }
            // Concurrent write updated or removed the candidate slot while spilling; abort without clobbering.
            return Ok(false);
        }
        Ok(false)
    }

    /// Commits (flushes and removes) all cached blocks in `[start_block, end_block)`
    /// without holding any shard spinlock across the `on_block` I/O callback.
    ///
    /// Uses snapshot + generation CAS validation so a failed I/O or concurrent modification
    /// leaves uncommitted/newer blocks intact.
    /// Returns `(committed_count, freed_tier1_bytes, freed_tier2_bytes, freed_tier2_lbas)`.
    #[allow(clippy::type_complexity)]
    pub fn commit_range<F, E>(
        &self,
        start_block: u64,
        end_block: u64,
        mut on_block: F,
    ) -> Result<(usize, u64, u64, Vec<u64>), (E, u64, u64, Vec<u64>)>
    where
        F: FnMut(u64, &CacheSlot) -> Result<(), E>,
    {
        if start_block >= end_block {
            return Ok((0, 0, 0, Vec::new()));
        }

        let mut committed = 0usize;
        let mut freed_tier1 = 0u64;
        let mut freed_tier2 = 0u64;
        let mut freed_lbas = Vec::new();

        for shard in &self.shards {
            let mut cursor = start_block;
            while cursor < end_block {
                let next_entry = {
                    let _guard = shard.lock.lock_shared();
                    // SAFETY:
                    // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
                    // 2. Alignment: `BTreeMap` is properly aligned.
                    // 3. Thread Synchronization: Shared lock held only to snapshot next item prior to I/O.
                    // 4. Memory Ownership: Snapshot `CacheSlot` owns a temporary copy until dropped below.
                    unsafe {
                        let map = &*shard.entries.get();
                        map.range(cursor..end_block).next().map(|(&k, slot)| {
                            let snap = match &slot.location {
                                SlotLocation::Tier1Ram(ram) => CacheSlot::new_ram(ram),
                                SlotLocation::Tier2Disk { physical_lba } => {
                                    CacheSlot::new_disk(*physical_lba)
                                }
                            };
                            (k, snap, slot.generation)
                        })
                    }
                };

                let Some((key, snapshot_slot, observed_gen)) = next_entry else {
                    break;
                };

                if let Err(err) = on_block(key, &snapshot_slot) {
                    return Err((err, freed_tier1, freed_tier2, freed_lbas));
                }

                {
                    let _guard = shard.lock.lock_exclusive();
                    // SAFETY:
                    // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
                    // 2. Alignment: `BTreeMap` is properly aligned.
                    // 3. Thread Synchronization: Exclusive lock validates `generation` before removal.
                    // 4. Memory Ownership: Removed slot ownership transfers here for byte accounting.
                    unsafe {
                        let map = &mut *shard.entries.get();
                        if map.get(&key).is_some_and(|s| s.generation == observed_gen) {
                            if let Some(removed) = map.remove(&key) {
                                self.total_entries.fetch_sub(1, Ordering::Relaxed);
                                self.metadata_bytes
                                    .fetch_sub(ENTRY_METADATA_BYTES, Ordering::Relaxed);
                                committed += 1;
                                match removed.location {
                                    SlotLocation::Tier1Ram(_) => {
                                        freed_tier1 = freed_tier1.saturating_add(BLOCK_SIZE as u64);
                                    }
                                    SlotLocation::Tier2Disk { physical_lba } => {
                                        freed_tier2 = freed_tier2.saturating_add(BLOCK_SIZE as u64);
                                        freed_lbas.push(physical_lba);
                                    }
                                }
                            }
                        }
                    }
                }

                match key.checked_add(1) {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        }

        Ok((committed, freed_tier1, freed_tier2, freed_lbas))
    }

    /// Reclaims (discards without disk I/O) all cached blocks in `[start_block, end_block)`.
    pub fn reclaim_range(&self, start_block: u64, end_block: u64) -> (usize, u64, u64, Vec<u64>) {
        if start_block >= end_block {
            return (0, 0, 0, Vec::new());
        }

        let mut reclaimed = 0usize;
        let mut freed_tier1 = 0u64;
        let mut freed_tier2 = 0u64;
        let mut freed_lbas = Vec::new();

        for shard in &self.shards {
            let _guard = shard.lock.lock_exclusive();
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: Exclusive lock held per shard with zero I/O callbacks.
            // 4. Memory Ownership: Removes and drops discarded `CacheSlot` entries cleanly.
            unsafe {
                let map = &mut *shard.entries.get();
                let keys: Vec<u64> = map.range(start_block..end_block).map(|(k, _)| *k).collect();
                for key in keys {
                    if let Some(removed) = map.remove(&key) {
                        self.total_entries.fetch_sub(1, Ordering::Relaxed);
                        self.metadata_bytes
                            .fetch_sub(ENTRY_METADATA_BYTES, Ordering::Relaxed);
                        reclaimed += 1;
                        match removed.location {
                            SlotLocation::Tier1Ram(_) => {
                                freed_tier1 = freed_tier1.saturating_add(BLOCK_SIZE as u64);
                            }
                            SlotLocation::Tier2Disk { physical_lba } => {
                                freed_tier2 = freed_tier2.saturating_add(BLOCK_SIZE as u64);
                                freed_lbas.push(physical_lba);
                            }
                        }
                    }
                }
            }
        }

        (reclaimed, freed_tier1, freed_tier2, freed_lbas)
    }

    /// Discards all entries across all shards (instant reboot-to-restore rollback).
    pub fn clear(&self) {
        let mut guards = Vec::with_capacity(self.shards.len());
        for shard in &self.shards {
            let guard = shard.lock.lock_exclusive();
            // SAFETY:
            // 1. Pointer Validity: `shard.entries.get()` points to a live `BTreeMap`.
            // 2. Alignment: `BTreeMap` is properly aligned.
            // 3. Thread Synchronization: All exclusive shard guards are acquired in canonical index order
            //    and held across both map clearing and `dirty_bitmap.clear()`.
            // 4. Memory Ownership: Clears and drops all `CacheSlot` entries cleanly before unlocking.
            unsafe {
                (*shard.entries.get()).clear();
            }
            guards.push(guard);
        }
        self.dirty_bitmap.clear();
        self.total_entries.store(0, Ordering::Release);
        self.metadata_bytes.store(0, Ordering::Release);
        drop(guards);
    }
}
