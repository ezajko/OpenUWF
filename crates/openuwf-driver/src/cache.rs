//! Tier 1 RAM Lookaside and Tier 2 Disk Swap Hybrid Overlay Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Handles 4 KB block buffering, direct-to-disk spillover, capacity enforcement, and rollback.

extern crate alloc;

use crate::radix::{
    calculate_block_extents, CacheSlot, RadixError, SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK,
};
use crate::sharded_map::{ShardedOverlayMap, DEFAULT_SHARD_COUNT};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use openuwf_protocol::ioctl::{
    OuwfOverlayConfigReq, OuwfOverlayStatsReply, OuwfSwapConfigReq, OuwfSwapExtentDescriptor,
    OUWF_PROTOCOL_MAGIC,
};

/// Operational threshold state of the hybrid overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayThresholdState {
    Normal,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    CapacityExceeded {
        used_bytes: u64,
        requested_bytes: u64,
        max_bytes: u64,
    },
    Radix(RadixError),
    InvalidExtent,
    BufferTooSmall {
        required: usize,
        provided: usize,
    },
    BaseFetchFailed,
    DiskIoFailed,
    Tier2NotConfigured,
    Tier2Exhausted,
}

impl From<RadixError> for CacheError {
    fn from(err: RadixError) -> Self {
        Self::Radix(err)
    }
}

/// Lookup result for a block read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheLookup {
    HitRam,
    HitDisk { physical_lba: u64 },
    Miss,
}

/// Default number of swap virtual blocks reserved at the head of Tier 2 for single-slot superblock.
pub const DEFAULT_SUPERBLOCK_RESERVED_BLOCKS: u64 = 1;

/// Number of 4 KB blocks reserved at the head of Tier 2 when dual-slot A/B superblocks are enabled.
pub const AB_SUPERBLOCK_RESERVED_BLOCKS: u64 = 2;

/// Tracks whether a Tier 2 swap allocation came from `free_blocks` or bumped `next_free_virtual_block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapAlloc {
    pub physical_lba: u64,
    pub from_free_list: bool,
}

/// Table of contiguous physical sector extents allocated to the Tier 2 swap file.
#[derive(Debug, Clone, Default)]
pub struct SwapExtentTable {
    pub extents: Vec<OuwfSwapExtentDescriptor>,
    pub total_swap_bytes: u64,
    pub next_free_virtual_block: u64,
    pub free_blocks: Vec<u64>,
    pub reserved_blocks: u64,
}

impl SwapExtentTable {
    pub fn new() -> Self {
        Self {
            extents: Vec::new(),
            total_swap_bytes: 0,
            next_free_virtual_block: DEFAULT_SUPERBLOCK_RESERVED_BLOCKS,
            free_blocks: Vec::new(),
            reserved_blocks: DEFAULT_SUPERBLOCK_RESERVED_BLOCKS,
        }
    }

    pub fn configure(&mut self, descriptors: &[OuwfSwapExtentDescriptor], total_bytes: u64) {
        self.configure_with_reserved_blocks(
            descriptors,
            total_bytes,
            DEFAULT_SUPERBLOCK_RESERVED_BLOCKS,
        );
    }

    /// Configures physical swap extents while reserving `reserved_blocks` leading 4 KB slots.
    pub fn configure_with_reserved_blocks(
        &mut self,
        descriptors: &[OuwfSwapExtentDescriptor],
        total_bytes: u64,
        reserved_blocks: u64,
    ) {
        let reserved = reserved_blocks.max(DEFAULT_SUPERBLOCK_RESERVED_BLOCKS);
        self.extents.clear();
        self.extents.extend_from_slice(descriptors);
        self.total_swap_bytes = total_bytes;
        self.reserved_blocks = reserved;
        self.next_free_virtual_block = reserved;
        self.free_blocks.clear();
    }

    /// Resolves any virtual 4 KB swap block index onto a physical volume sector LBA.
    pub fn virtual_block_to_physical_lba(&self, target_vblock: u64) -> Option<u64> {
        let needed_bytes = target_vblock
            .checked_add(1)?
            .checked_mul(BLOCK_SIZE as u64)?;
        if needed_bytes > self.total_swap_bytes {
            return None;
        }
        for ext in &self.extents {
            let ext_end = ext.virtual_block_start.saturating_add(ext.block_count);
            if target_vblock >= ext.virtual_block_start && target_vblock < ext_end {
                let offset_blocks = target_vblock - ext.virtual_block_start;
                return Some(ext.physical_lba + (offset_blocks * SECTORS_PER_BLOCK));
            }
        }
        None
    }

    pub fn superblock_physical_lba(&self) -> Option<u64> {
        self.extents.first().map(|e| e.physical_lba)
    }

    /// Resolves the physical sector LBAs for 4 KB Slot A (virtual block 0) and Slot B (virtual block 1).
    pub fn ab_superblock_physical_lbas(&self) -> Option<(u64, u64)> {
        if self.reserved_blocks < AB_SUPERBLOCK_RESERVED_BLOCKS {
            return None;
        }
        let slot_a = self.virtual_block_to_physical_lba(0)?;
        let slot_b = self.virtual_block_to_physical_lba(1)?;
        Some((slot_a, slot_b))
    }

    /// Allocates a Tier 2 physical LBA and records its provenance for safe error rollback.
    pub fn allocate_block_tracked(&mut self) -> Result<SwapAlloc, CacheError> {
        if self.extents.is_empty() {
            return Err(CacheError::Tier2NotConfigured);
        }
        if let Some(recycled_lba) = self.free_blocks.pop() {
            return Ok(SwapAlloc {
                physical_lba: recycled_lba,
                from_free_list: true,
            });
        }
        let target_vblock = self.next_free_virtual_block;
        let Some(physical_lba) = self.virtual_block_to_physical_lba(target_vblock) else {
            return Err(CacheError::Tier2Exhausted);
        };
        self.next_free_virtual_block += 1;
        Ok(SwapAlloc {
            physical_lba,
            from_free_list: false,
        })
    }

    pub fn allocate_block(&mut self) -> Result<u64, CacheError> {
        self.allocate_block_tracked().map(|a| a.physical_lba)
    }

    /// Rolls back an unused Tier 2 swap allocation on disk I/O failure.
    pub fn rollback_alloc(&mut self, alloc: SwapAlloc) {
        if alloc.from_free_list {
            self.free_blocks.push(alloc.physical_lba);
        } else {
            self.next_free_virtual_block = self
                .next_free_virtual_block
                .saturating_sub(1)
                .max(self.reserved_blocks);
        }
    }

    /// Returns a reclaimed Tier 2 physical LBA to the free pool for reuse.
    pub fn free_block(&mut self, physical_lba: u64) {
        self.free_blocks.push(physical_lba);
    }

    pub fn reset(&mut self) {
        self.next_free_virtual_block = self.reserved_blocks.max(DEFAULT_SUPERBLOCK_RESERVED_BLOCKS);
        self.free_blocks.clear();
    }
}

/// Hybrid Tier 1 (RAM) + Tier 2 (Disk Swap) Overlay Controller.
pub struct OverlayCache {
    map: ShardedOverlayMap,
    swap_extents: SwapExtentTable,
    tier1_max_bytes: u64,
    tier1_used_bytes: u64,
    tier2_max_bytes: u64,
    tier2_used_bytes: u64,
    warning_threshold_pct: u32,
    critical_reboot_pct: u32,
    overflow_drop_count: u64,
    total_writes: u64,
    total_reads: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

impl Default for OverlayCache {
    fn default() -> Self {
        let default_config = OuwfOverlayConfigReq::default();
        Self::new(
            default_config.tier1_max_bytes,
            default_config.tier2_max_bytes,
            default_config.warning_threshold_pct,
            default_config.critical_reboot_pct,
        )
    }
}

impl OverlayCache {
    pub fn new(
        tier1_max_bytes: u64,
        tier2_max_bytes: u64,
        warning_threshold_pct: u32,
        critical_reboot_pct: u32,
    ) -> Self {
        Self {
            map: ShardedOverlayMap::new(DEFAULT_SHARD_COUNT),
            swap_extents: SwapExtentTable::new(),
            tier1_max_bytes,
            tier1_used_bytes: 0,
            tier2_max_bytes,
            tier2_used_bytes: 0,
            warning_threshold_pct,
            critical_reboot_pct,
            overflow_drop_count: 0,
            total_writes: 0,
            total_reads: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
        }
    }

    pub fn configure(&mut self, config: &OuwfOverlayConfigReq) {
        self.tier1_max_bytes = config.tier1_max_bytes;
        self.tier2_max_bytes = config.tier2_max_bytes;
        self.warning_threshold_pct = config.warning_threshold_pct;
        self.critical_reboot_pct = config.critical_reboot_pct;
    }

    pub fn configure_swap(&mut self, config: &OuwfSwapConfigReq) {
        self.configure_swap_with_reserved(config, DEFAULT_SUPERBLOCK_RESERVED_BLOCKS);
    }

    /// Configures Tier 2 swap extents while reserving `reserved_blocks` leading 4 KB superblock slots.
    pub fn configure_swap_with_reserved(
        &mut self,
        config: &OuwfSwapConfigReq,
        reserved_blocks: u64,
    ) {
        let count = config.extent_count as usize;
        let slice = if count <= config.extents.len() {
            &config.extents[..count]
        } else {
            &config.extents[..]
        };
        self.swap_extents.configure_with_reserved_blocks(
            slice,
            config.total_swap_bytes,
            reserved_blocks,
        );
        self.tier2_max_bytes = config.total_swap_bytes;
    }

    pub fn superblock_physical_lba(&self) -> Option<u64> {
        self.swap_extents.superblock_physical_lba()
    }

    pub fn ab_superblock_physical_lbas(&self) -> Option<(u64, u64)> {
        self.swap_extents.ab_superblock_physical_lbas()
    }

    /// Writes a complete 4 KB block into the hybrid overlay.
    /// Spills to Tier 2 disk swap if Tier 1 RAM limit is saturated.
    pub fn write_block<W>(
        &mut self,
        block_index: u64,
        data: &[u8; BLOCK_SIZE],
        mut disk_writer: W,
    ) -> Result<(), CacheError>
    where
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        self.total_writes += 1;

        // Check if the block is already cached (shared/exclusive shard lock)
        if self
            .map
            .upsert_ram_or_disk(block_index, data, |lba, buf| disk_writer(lba, buf))?
            .is_some()
        {
            return Ok(());
        }

        // New block allocation path
        let needed_ram = self.tier1_used_bytes.saturating_add(BLOCK_SIZE as u64);
        if needed_ram <= self.tier1_max_bytes {
            // Allocate in Tier 1 RAM lookaside cache
            let slot = CacheSlot::new_ram(data);
            self.map.insert(block_index, slot);
            self.tier1_used_bytes = needed_ram;
            return Ok(());
        }

        // Tier 1 RAM saturated -> Attempt Tier 2 Disk Swap Spillover
        let needed_disk = self.tier2_used_bytes.saturating_add(BLOCK_SIZE as u64);
        if needed_disk <= self.tier2_max_bytes {
            match self.swap_extents.allocate_block_tracked() {
                Ok(alloc) => {
                    if let Err(e) = disk_writer(alloc.physical_lba, data) {
                        self.swap_extents.rollback_alloc(alloc);
                        return Err(e);
                    }
                    let slot = CacheSlot::new_disk(alloc.physical_lba);
                    self.map.insert(block_index, slot);
                    self.tier2_used_bytes = needed_disk;
                    return Ok(());
                }
                Err(CacheError::Tier2Exhausted) | Err(CacheError::Tier2NotConfigured) => {
                    // Fall through to capacity exceeded
                }
                Err(e) => return Err(e),
            }
        }

        // Both Tier 1 and Tier 2 exhausted -> Fail-Safe Guard (STATUS_DISK_FULL)
        self.overflow_drop_count += 1;
        Err(CacheError::CapacityExceeded {
            used_bytes: self.tier1_used_bytes.saturating_add(self.tier2_used_bytes),
            requested_bytes: BLOCK_SIZE as u64,
            max_bytes: self.tier1_max_bytes.saturating_add(self.tier2_max_bytes),
        })
    }

    /// Actively evicts one Tier 1 RAM block into Tier 2 disk swap, freeing 4 KB of RAM.
    pub fn evict_tier1_block_to_tier2<W>(&mut self, mut disk_writer: W) -> Result<bool, CacheError>
    where
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        let needed_disk = self.tier2_used_bytes.saturating_add(BLOCK_SIZE as u64);
        if needed_disk > self.tier2_max_bytes {
            return Err(CacheError::Tier2Exhausted);
        }

        let swap_extents = &mut self.swap_extents;
        let mut pending_alloc: Option<SwapAlloc> = None;
        let evicted = self.map.evict_one_tier1_to_tier2(|_block_idx, ram_data| {
            let alloc = swap_extents.allocate_block_tracked()?;
            if let Err(e) = disk_writer(alloc.physical_lba, ram_data) {
                swap_extents.rollback_alloc(alloc);
                return Err(e);
            }
            pending_alloc = Some(alloc);
            Ok::<u64, CacheError>(alloc.physical_lba)
        })?;

        if evicted {
            self.tier1_used_bytes = self.tier1_used_bytes.saturating_sub(BLOCK_SIZE as u64);
            self.tier2_used_bytes = needed_disk;
        } else if let Some(alloc) = pending_alloc {
            self.swap_extents.rollback_alloc(alloc);
        }
        Ok(evicted)
    }

    /// Writes partial block data, fetching base data if needed.
    pub fn write_partial<F, W, R>(
        &mut self,
        block_index: u64,
        offset: usize,
        data: &[u8],
        base_fetcher: F,
        mut disk_writer: W,
        mut disk_reader: R,
    ) -> Result<(), CacheError>
    where
        F: FnOnce(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
        R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        if offset
            .checked_add(data.len())
            .is_none_or(|end| end > BLOCK_SIZE)
        {
            return Err(CacheError::InvalidExtent);
        }

        if self.map.update_existing_partial(
            block_index,
            offset,
            data,
            &mut disk_reader,
            &mut disk_writer,
        )? {
            self.total_writes += 1;
            return Ok(());
        }

        // Read base data from physical volume (write_block increments total_writes)
        let mut base_buffer = [0u8; BLOCK_SIZE];
        base_fetcher(block_index, &mut base_buffer)?;
        base_buffer[offset..offset + data.len()].copy_from_slice(data);

        // Store via normal block write
        self.write_block(block_index, &base_buffer, disk_writer)
    }

    /// Writes a range of sectors into the hybrid overlay.
    pub fn write_sectors<F, W, R>(
        &mut self,
        starting_lba: SectorLba,
        sector_count: u64,
        buffer: &[u8],
        mut base_fetcher: F,
        mut disk_writer: W,
        mut disk_reader: R,
    ) -> Result<(), CacheError>
    where
        F: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
        R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        if sector_count == 0 {
            return Err(CacheError::InvalidExtent);
        }
        let extents = calculate_block_extents(starting_lba, sector_count);
        if extents.is_empty() {
            return Err(CacheError::InvalidExtent);
        }
        let total_bytes: usize = extents.iter().map(|e| e.length).sum();
        if buffer.len() < total_bytes {
            return Err(CacheError::BufferTooSmall {
                required: total_bytes,
                provided: buffer.len(),
            });
        }
        for ext in extents {
            let slice = &buffer[ext.buffer_offset..ext.buffer_offset + ext.length];
            if ext.length == BLOCK_SIZE && ext.block_offset == 0 {
                let mut full_block = [0u8; BLOCK_SIZE];
                full_block.copy_from_slice(slice);
                self.write_block(ext.block_index, &full_block, &mut disk_writer)?;
            } else {
                self.write_partial(
                    ext.block_index,
                    ext.block_offset,
                    slice,
                    |idx, buf| base_fetcher(idx, buf),
                    &mut disk_writer,
                    &mut disk_reader,
                )?;
            }
        }
        Ok(())
    }

    /// Reads a 4 KB block using shared lockless/reader-lock semantics.
    pub fn read_block<R>(
        &self,
        block_index: u64,
        out_buffer: &mut [u8; BLOCK_SIZE],
        mut disk_reader: R,
    ) -> Result<CacheLookup, CacheError>
    where
        R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        self.total_reads.fetch_add(1, Ordering::Relaxed);

        if let Some(lookup) = self.map.lookup_copy(block_index, out_buffer) {
            match lookup {
                Err(()) => {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    Ok(CacheLookup::HitRam)
                }
                Ok(physical_lba) => {
                    disk_reader(physical_lba, out_buffer)?;
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    Ok(CacheLookup::HitDisk { physical_lba })
                }
            }
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            Ok(CacheLookup::Miss)
        }
    }

    /// Instant rollback: discards all in-memory and Tier 2 disk allocations.
    pub fn rollback(&mut self) {
        self.map.clear();
        self.swap_extents.reset();
        self.tier1_used_bytes = 0;
        self.tier2_used_bytes = 0;
    }

    /// Returns `true` if no region in `start_block..=end_block_inclusive` has been dirtied.
    #[inline]
    pub fn is_block_range_clean(&self, start_block: u64, end_block_inclusive: u64) -> bool {
        self.map
            .is_block_range_clean(start_block, end_block_inclusive)
    }

    /// Reclaims (discards without flushing to base disk) all dirty overlay blocks in
    /// `[start_block, end_block)` in response to a `TRIM`/`UNMAP` request.
    pub fn reclaim_block_range(&mut self, start_block: u64, end_block: u64) -> usize {
        let (reclaimed, freed_t1, freed_t2, freed_lbas) =
            self.map.reclaim_range(start_block, end_block);
        self.tier1_used_bytes = self.tier1_used_bytes.saturating_sub(freed_t1);
        self.tier2_used_bytes = self.tier2_used_bytes.saturating_sub(freed_t2);
        for lba in freed_lbas {
            self.swap_extents.free_block(lba);
        }
        reclaimed
    }

    /// Synchronously commits dirty overlay blocks in `[start_block, end_block)` to base disk.
    pub fn commit_block_range<W, R>(
        &mut self,
        start_block: u64,
        end_block: u64,
        mut base_writer: W,
        mut swap_reader: R,
    ) -> Result<usize, CacheError>
    where
        W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
        R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        let mut buf = [0u8; BLOCK_SIZE];
        match self
            .map
            .commit_range(start_block, end_block, |block_idx, slot| {
                match &slot.location {
                    crate::radix::SlotLocation::Tier1Ram(ram) => {
                        base_writer(block_idx, ram.as_ref())
                    }
                    crate::radix::SlotLocation::Tier2Disk { physical_lba } => {
                        swap_reader(*physical_lba, &mut buf)?;
                        base_writer(block_idx, &buf)
                    }
                }
            }) {
            Ok((committed, freed_t1, freed_t2, freed_lbas)) => {
                self.tier1_used_bytes = self.tier1_used_bytes.saturating_sub(freed_t1);
                self.tier2_used_bytes = self.tier2_used_bytes.saturating_sub(freed_t2);
                for lba in freed_lbas {
                    self.swap_extents.free_block(lba);
                }
                Ok(committed)
            }
            Err((err, freed_t1, freed_t2, freed_lbas)) => {
                self.tier1_used_bytes = self.tier1_used_bytes.saturating_sub(freed_t1);
                self.tier2_used_bytes = self.tier2_used_bytes.saturating_sub(freed_t2);
                for lba in freed_lbas {
                    self.swap_extents.free_block(lba);
                }
                Err(err)
            }
        }
    }

    /// Evaluates current overlay consumption against configured warning/critical thresholds.
    pub fn threshold_state(&self) -> OverlayThresholdState {
        let max = self.max_bytes();
        if max == 0 {
            return OverlayThresholdState::Critical;
        }
        let pct = (self.used_bytes().saturating_mul(100)) / max;
        if pct >= self.critical_reboot_pct as u64 {
            OverlayThresholdState::Critical
        } else if pct >= self.warning_threshold_pct as u64 {
            OverlayThresholdState::Warning
        } else {
            OverlayThresholdState::Normal
        }
    }

    pub fn metadata_bytes(&self) -> u64 {
        self.map.metadata_bytes()
    }

    /// Returns the current overlay statistics.
    pub fn stats(&self, overlay_type: u32) -> OuwfOverlayStatsReply {
        OuwfOverlayStatsReply {
            magic: OUWF_PROTOCOL_MAGIC,
            overlay_type,
            tier1_ram_used_bytes: self.tier1_used_bytes,
            tier1_ram_max_bytes: self.tier1_max_bytes,
            tier2_disk_used_bytes: self.tier2_used_bytes,
            tier2_disk_max_bytes: self.tier2_max_bytes,
            dirty_radix_nodes: self.map.len() as u64,
            overflow_drop_count: self.overflow_drop_count,
            _reserved: 0,
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.tier1_used_bytes + self.tier2_used_bytes
    }

    pub fn tier1_used_bytes(&self) -> u64 {
        self.tier1_used_bytes
    }

    pub fn tier2_used_bytes(&self) -> u64 {
        self.tier2_used_bytes
    }

    pub fn max_bytes(&self) -> u64 {
        self.tier1_max_bytes + self.tier2_max_bytes
    }

    pub fn total_reads(&self) -> u64 {
        self.total_reads.load(Ordering::Relaxed)
    }

    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }

    pub fn cache_misses(&self) -> u64 {
        self.cache_misses.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_hybrid_overlay_tier1_to_tier2_spillover() {
        let mut cache = OverlayCache::new(4096, 8192, 80, 92);

        let swap_req = OuwfSwapConfigReq {
            magic: OUWF_PROTOCOL_MAGIC,
            extent_count: 1,
            total_swap_bytes: 3 * BLOCK_SIZE as u64,
            extents: [
                OuwfSwapExtentDescriptor {
                    virtual_block_start: 0,
                    physical_lba: 100_000,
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

        let mut mock_disk_writes: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();

        let block_0_data = [0x11u8; BLOCK_SIZE];
        let block_1_data = [0x22u8; BLOCK_SIZE];
        let block_2_data = [0x33u8; BLOCK_SIZE];
        let block_3_data = [0x44u8; BLOCK_SIZE];

        // 1. Write Block 0 -> Fits in Tier 1 RAM
        cache
            .write_block(0, &block_0_data, |_lba, _data| {
                panic!("no disk write expected")
            })
            .unwrap();
        assert_eq!(cache.tier1_used_bytes(), 4096);
        assert_eq!(cache.tier2_used_bytes(), 0);

        // 2. Write Block 1 -> Tier 1 RAM full -> Spills to Tier 2 Disk Swap at LBA 100,008 (block 1)
        cache
            .write_block(1, &block_1_data, |lba, data| {
                mock_disk_writes.insert(lba, *data);
                Ok(())
            })
            .unwrap();
        assert_eq!(cache.tier1_used_bytes(), 4096);
        assert_eq!(cache.tier2_used_bytes(), 4096);
        assert!(mock_disk_writes.contains_key(&100_008)); // 100,000 + (1 * 8)

        // 3. Write Block 2 -> Spills to Tier 2 Disk Swap at LBA 100,016 (block 2)
        cache
            .write_block(2, &block_2_data, |lba, data| {
                mock_disk_writes.insert(lba, *data);
                Ok(())
            })
            .unwrap();
        assert_eq!(cache.tier1_used_bytes(), 4096);
        assert_eq!(cache.tier2_used_bytes(), 8192);

        // 4. Write Block 3 -> Both Tier 1 and Tier 2 full -> CapacityExceeded
        let err = cache
            .write_block(3, &block_3_data, |_lba, _data| Ok(()))
            .unwrap_err();
        match err {
            CacheError::CapacityExceeded {
                used_bytes,
                max_bytes,
                ..
            } => {
                assert_eq!(used_bytes, 12288);
                assert_eq!(max_bytes, 16384);
            }
            other => panic!("expected CapacityExceeded, got {:?}", other),
        }

        // 5. Verify Reads: Block 0 is HitRam, Block 1 is HitDisk
        let mut read_buf = [0u8; BLOCK_SIZE];
        let lookup_0 = cache
            .read_block(0, &mut read_buf, |_lba, _buf| {
                panic!("RAM block should not read disk")
            })
            .unwrap();
        assert_eq!(lookup_0, CacheLookup::HitRam);
        assert_eq!(read_buf, block_0_data);

        let lookup_1 = cache
            .read_block(1, &mut read_buf, |lba, buf| {
                buf.copy_from_slice(mock_disk_writes.get(&lba).unwrap());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            lookup_1,
            CacheLookup::HitDisk {
                physical_lba: 100_008
            }
        );
        assert_eq!(read_buf, block_1_data);

        // 6. Verify Instant Rollback
        cache.rollback();
        assert_eq!(cache.tier1_used_bytes(), 0);
        assert_eq!(cache.tier2_used_bytes(), 0);
        assert_eq!(
            cache
                .read_block(0, &mut read_buf, |_lba, _b| Ok(()))
                .unwrap(),
            CacheLookup::Miss
        );
        assert_eq!(
            cache
                .read_block(1, &mut read_buf, |_lba, _b| Ok(()))
                .unwrap(),
            CacheLookup::Miss
        );
    }
}
