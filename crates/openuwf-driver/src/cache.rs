//! Tier 1 RAM Lookaside Cache Engine for OpenUWF
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Handles 4 KB block buffering, capacity enforcement, and rollback.

extern crate alloc;

use crate::radix::{
    calculate_block_extents, CacheSlot, RadixError, RadixTree, SectorLba, BLOCK_SIZE,
};
use openuwf_protocol::ioctl::{OuwfOverlayConfigReq, OuwfOverlayStatsReply, OUWF_PROTOCOL_MAGIC};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheError {
    CapacityExceeded {
        used_bytes: u64,
        requested_bytes: u64,
        max_bytes: u64,
    },
    Radix(RadixError),
    InvalidExtent,
    BaseFetchFailed,
}

impl From<RadixError> for CacheError {
    fn from(err: RadixError) -> Self {
        Self::Radix(err)
    }
}

/// Tier 1 RAM Lookaside Cache Controller.
pub struct OverlayCache {
    radix: RadixTree,
    tier1_max_bytes: u64,
    tier1_used_bytes: u64,
    warning_threshold_pct: u32,
    critical_reboot_pct: u32,
    overflow_drop_count: u64,
    total_writes: u64,
    total_reads: u64,
    cache_hits: u64,
    cache_misses: u64,
}

impl Default for OverlayCache {
    fn default() -> Self {
        let default_config = OuwfOverlayConfigReq::default();
        Self::new(
            default_config.tier1_max_bytes,
            default_config.warning_threshold_pct,
            default_config.critical_reboot_pct,
        )
    }
}

impl OverlayCache {
    pub fn new(tier1_max_bytes: u64, warning_threshold_pct: u32, critical_reboot_pct: u32) -> Self {
        Self {
            radix: RadixTree::new(),
            tier1_max_bytes,
            tier1_used_bytes: 0,
            warning_threshold_pct,
            critical_reboot_pct,
            overflow_drop_count: 0,
            total_writes: 0,
            total_reads: 0,
            cache_hits: 0,
            cache_misses: 0,
        }
    }

    pub fn configure(&mut self, config: &OuwfOverlayConfigReq) {
        self.tier1_max_bytes = config.tier1_max_bytes;
        self.warning_threshold_pct = config.warning_threshold_pct;
        self.critical_reboot_pct = config.critical_reboot_pct;
    }

    /// Writes a complete 4 KB block into the RAM lookaside cache.
    pub fn write_block(&mut self, block_index: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), CacheError> {
        self.total_writes += 1;

        // Check if the block is already cached (overwriting does not consume new RAM)
        if let Some(existing_slot) = self.radix.get_mut(block_index)? {
            existing_slot.data.copy_from_slice(data);
            existing_slot.is_dirty = true;
            return Ok(());
        }

        // Validate capacity before allocating new block
        let needed_bytes = self.tier1_used_bytes.saturating_add(BLOCK_SIZE as u64);
        if needed_bytes > self.tier1_max_bytes {
            self.overflow_drop_count += 1;
            return Err(CacheError::CapacityExceeded {
                used_bytes: self.tier1_used_bytes,
                requested_bytes: BLOCK_SIZE as u64,
                max_bytes: self.tier1_max_bytes,
            });
        }

        let slot = CacheSlot::new(data);
        self.radix.insert(block_index, slot)?;
        self.tier1_used_bytes = needed_bytes;

        Ok(())
    }

    /// Writes partial block data, fetching base data from disk if the block is not yet cached.
    pub fn write_partial<F>(
        &mut self,
        block_index: u64,
        offset: usize,
        data: &[u8],
        base_fetcher: F,
    ) -> Result<(), CacheError>
    where
        F: FnOnce(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        if offset + data.len() > BLOCK_SIZE {
            return Err(CacheError::InvalidExtent);
        }

        self.total_writes += 1;

        if let Some(existing_slot) = self.radix.get_mut(block_index)? {
            existing_slot.data[offset..offset + data.len()].copy_from_slice(data);
            existing_slot.is_dirty = true;
            return Ok(());
        }

        // New block allocation check
        let needed_bytes = self.tier1_used_bytes.saturating_add(BLOCK_SIZE as u64);
        if needed_bytes > self.tier1_max_bytes {
            self.overflow_drop_count += 1;
            return Err(CacheError::CapacityExceeded {
                used_bytes: self.tier1_used_bytes,
                requested_bytes: BLOCK_SIZE as u64,
                max_bytes: self.tier1_max_bytes,
            });
        }

        // Read pristine data from underlying physical device
        let mut base_buffer = [0u8; BLOCK_SIZE];
        base_fetcher(block_index, &mut base_buffer)?;

        // Apply modification overlay
        base_buffer[offset..offset + data.len()].copy_from_slice(data);

        let slot = CacheSlot::new(&base_buffer);
        self.radix.insert(block_index, slot)?;
        self.tier1_used_bytes = needed_bytes;

        Ok(())
    }

    /// Writes a range of sectors into the cache.
    pub fn write_sectors<F>(
        &mut self,
        starting_lba: SectorLba,
        sector_count: u64,
        buffer: &[u8],
        mut base_fetcher: F,
    ) -> Result<(), CacheError>
    where
        F: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        let extents = calculate_block_extents(starting_lba, sector_count);
        for ext in extents {
            let slice = &buffer[ext.buffer_offset..ext.buffer_offset + ext.length];
            if ext.length == BLOCK_SIZE && ext.block_offset == 0 {
                let mut full_block = [0u8; BLOCK_SIZE];
                full_block.copy_from_slice(slice);
                self.write_block(ext.block_index, &full_block)?;
            } else {
                self.write_partial(ext.block_index, ext.block_offset, slice, |idx, buf| {
                    base_fetcher(idx, buf)
                })?;
            }
        }
        Ok(())
    }

    /// Reads a 4 KB block. Returns `Ok(true)` on cache hit, or `Ok(false)` on cache miss.
    pub fn read_block(&mut self, block_index: u64, out_buffer: &mut [u8; BLOCK_SIZE]) -> Result<bool, CacheError> {
        self.total_reads += 1;

        if let Some(slot) = self.radix.get(block_index)? {
            out_buffer.copy_from_slice(&*slot.data);
            self.cache_hits += 1;
            Ok(true)
        } else {
            self.cache_misses += 1;
            Ok(false)
        }
    }

    /// Instant rollback: discards all in-memory changes.
    pub fn rollback(&mut self) {
        self.radix.clear();
        self.tier1_used_bytes = 0;
    }

    /// Returns the current overlay statistics.
    pub fn stats(&self, overlay_type: u32) -> OuwfOverlayStatsReply {
        OuwfOverlayStatsReply {
            magic: OUWF_PROTOCOL_MAGIC,
            overlay_type,
            tier1_ram_used_bytes: self.tier1_used_bytes,
            tier1_ram_max_bytes: self.tier1_max_bytes,
            tier2_disk_used_bytes: 0,
            tier2_disk_max_bytes: 0,
            dirty_radix_nodes: self.radix.dirty_count() as u64,
            overflow_drop_count: self.overflow_drop_count,
            _reserved: 0,
        }
    }

    pub fn used_bytes(&self) -> u64 {
        self.tier1_used_bytes
    }

    pub fn max_bytes(&self) -> u64 {
        self.tier1_max_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_overlay_cache_write_and_read_hit() {
        let mut cache = OverlayCache::new(1024 * 1024, 80, 92);
        let block_data = [0x55u8; BLOCK_SIZE];

        cache.write_block(42, &block_data).unwrap();
        assert_eq!(cache.used_bytes(), BLOCK_SIZE as u64);

        let mut read_buf = [0u8; BLOCK_SIZE];
        let hit = cache.read_block(42, &mut read_buf).unwrap();
        assert!(hit);
        assert_eq!(read_buf, block_data);

        let miss = cache.read_block(999, &mut read_buf).unwrap();
        assert!(!miss);
    }

    #[test]
    fn test_overlay_cache_capacity_enforcement() {
        // Limit capacity to exactly 2 blocks (8,192 bytes)
        let mut cache = OverlayCache::new((2 * BLOCK_SIZE) as u64, 80, 92);
        let block_data = [0xAAu8; BLOCK_SIZE];

        // Block 1: Ok
        cache.write_block(1, &block_data).unwrap();
        assert_eq!(cache.used_bytes(), BLOCK_SIZE as u64);

        // Block 2: Ok
        cache.write_block(2, &block_data).unwrap();
        assert_eq!(cache.used_bytes(), (2 * BLOCK_SIZE) as u64);

        // Overwrite Block 1: Ok (does not consume extra capacity)
        cache.write_block(1, &block_data).unwrap();
        assert_eq!(cache.used_bytes(), (2 * BLOCK_SIZE) as u64);

        // Block 3: Fails with CapacityExceeded
        let err = cache.write_block(3, &block_data).unwrap_err();
        match err {
            CacheError::CapacityExceeded {
                used_bytes,
                requested_bytes,
                max_bytes,
            } => {
                assert_eq!(used_bytes, 8192);
                assert_eq!(requested_bytes, 4096);
                assert_eq!(max_bytes, 8192);
            }
            other => panic!("expected CapacityExceeded, got {:?}", other),
        }

        // Verify stats
        let stats = cache.stats(1);
        assert_eq!(stats.tier1_ram_used_bytes, 8192);
        assert_eq!(stats.overflow_drop_count, 1);
        assert_eq!(stats.dirty_radix_nodes, 2);
    }

    #[test]
    fn test_overlay_cache_partial_write_and_merge() {
        let mut cache = OverlayCache::new(1024 * 1024, 80, 92);

        // Write partial: 10 bytes at offset 100 on block 5
        let partial_data = [0x99u8; 10];
        cache
            .write_partial(5, 100, &partial_data, |_idx, buf| {
                // Base reader provides zeroes with a marker
                buf.fill(0x11);
                Ok(())
            })
            .unwrap();

        let mut read_buf = [0u8; BLOCK_SIZE];
        let hit = cache.read_block(5, &mut read_buf).unwrap();
        assert!(hit);
        assert_eq!(read_buf[0], 0x11);
        assert_eq!(read_buf[99], 0x11);
        assert_eq!(&read_buf[100..110], &[0x99u8; 10]);
        assert_eq!(read_buf[110], 0x11);
    }

    #[test]
    fn test_overlay_cache_rollback() {
        let mut cache = OverlayCache::new(1024 * 1024, 80, 92);
        let block_data = [0x77u8; BLOCK_SIZE];

        cache.write_block(10, &block_data).unwrap();
        cache.write_block(20, &block_data).unwrap();
        assert_eq!(cache.used_bytes(), (2 * BLOCK_SIZE) as u64);

        // Rollback
        cache.rollback();
        assert_eq!(cache.used_bytes(), 0);

        let mut read_buf = [0u8; BLOCK_SIZE];
        assert!(!cache.read_block(10, &mut read_buf).unwrap());
        assert!(!cache.read_block(20, &mut read_buf).unwrap());
    }
}
