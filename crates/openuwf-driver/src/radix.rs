//! Ephemeral In-Memory Radix Translation Engine for OpenUWF
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Target: 4 KB Block Translation (Level 1: 1,024 entries, Level 2: 1,024 entries)

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const BLOCK_SIZE: usize = 4096;
pub const SECTOR_SIZE: usize = 512;
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64; // 8 sectors per 4 KB block

pub const L1_ENTRIES: usize = 1024;
pub const L2_ENTRIES: usize = 1024;
pub const MAX_INDEXED_BLOCKS: u64 = (L1_ENTRIES * L2_ENTRIES) as u64; // 1,048,576 blocks (4 GiB)

const L2_BITS: usize = 10;
const L2_MASK: u64 = (1 << L2_BITS) - 1; // 0x3FF
const L1_MASK: u64 = (1 << L2_BITS) - 1; // 0x3FF

/// Global Non-Paged Pool allocation tracker (Specification 05, Section 5).
pub static ALLOCATED_NONPAGED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Strongly-typed 512-byte Sector Logical Block Address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectorLba(pub u64);

impl SectorLba {
    #[inline(always)]
    pub const fn to_block_index(self) -> u64 {
        self.0 / SECTORS_PER_BLOCK
    }

    #[inline(always)]
    pub const fn sector_offset_in_block(self) -> u64 {
        self.0 % SECTORS_PER_BLOCK
    }

    #[inline(always)]
    pub const fn byte_offset_in_block(self) -> usize {
        (self.sector_offset_in_block() * (SECTOR_SIZE as u64)) as usize
    }

    #[inline(always)]
    pub const fn to_byte_offset(self) -> u64 {
        self.0 * (SECTOR_SIZE as u64)
    }
}

/// A slice of a block modification during I/O dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockExtent {
    pub block_index: u64,
    pub block_offset: usize,
    pub length: usize,
    pub buffer_offset: usize,
}

/// Splits a linear sector range into 4 KB block extents.
pub fn calculate_block_extents(starting_lba: SectorLba, sector_count: u64) -> alloc::vec::Vec<BlockExtent> {
    if sector_count == 0 {
        return alloc::vec::Vec::new();
    }

    let total_bytes = (sector_count * (SECTOR_SIZE as u64)) as usize;
    let mut extents = alloc::vec::Vec::with_capacity((total_bytes / BLOCK_SIZE) + 2);

    let start_byte = starting_lba.to_byte_offset();
    let end_byte = start_byte + total_bytes as u64;

    let start_block = start_byte / (BLOCK_SIZE as u64);
    let end_block = (end_byte - 1) / (BLOCK_SIZE as u64);

    let mut current_buffer_offset = 0;

    for block_idx in start_block..=end_block {
        let block_start_byte = block_idx * (BLOCK_SIZE as u64);
        let block_end_byte = block_start_byte + (BLOCK_SIZE as u64);

        let overlap_start = core::cmp::max(start_byte, block_start_byte);
        let overlap_end = core::cmp::min(end_byte, block_end_byte);
        let slice_len = (overlap_end - overlap_start) as usize;
        let in_block_offset = (overlap_start - block_start_byte) as usize;

        extents.push(BlockExtent {
            block_index: block_idx,
            block_offset: in_block_offset,
            length: slice_len,
            buffer_offset: current_buffer_offset,
        });

        current_buffer_offset += slice_len;
    }

    extents
}

/// Storage location of a cached block: Tier 1 RAM vs. Tier 2 Physical Disk Swap.
#[derive(Debug, PartialEq, Eq)]
pub enum SlotLocation {
    Tier1Ram(Box<[u8; BLOCK_SIZE]>),
    Tier2Disk { physical_lba: u64 },
}

/// 4 KB RAM Lookaside / Tier 2 Disk Swap Cache Slot.
pub struct CacheSlot {
    pub location: SlotLocation,
    pub is_dirty: bool,
}

impl core::fmt::Debug for CacheSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.location {
            SlotLocation::Tier1Ram(_) => f
                .debug_struct("CacheSlot")
                .field("location", &"Tier1Ram")
                .field("is_dirty", &self.is_dirty)
                .field("size", &BLOCK_SIZE)
                .finish(),
            SlotLocation::Tier2Disk { physical_lba } => f
                .debug_struct("CacheSlot")
                .field("location", &"Tier2Disk")
                .field("physical_lba", physical_lba)
                .field("is_dirty", &self.is_dirty)
                .finish(),
        }
    }
}

impl CacheSlot {
    pub fn new(initial_data: &[u8; BLOCK_SIZE]) -> Self {
        Self::new_ram(initial_data)
    }

    pub fn new_ram(initial_data: &[u8; BLOCK_SIZE]) -> Self {
        let boxed_slice = vec![0u8; BLOCK_SIZE].into_boxed_slice();
        let mut data: Box<[u8; BLOCK_SIZE]> = match boxed_slice.try_into() {
            Ok(d) => d,
            Err(_) => unreachable!("slice size matches BLOCK_SIZE"),
        };
        data.copy_from_slice(initial_data);

        ALLOCATED_NONPAGED_BYTES.fetch_add(BLOCK_SIZE, Ordering::SeqCst);

        Self {
            location: SlotLocation::Tier1Ram(data),
            is_dirty: true,
        }
    }

    pub fn new_disk(physical_lba: u64) -> Self {
        Self {
            location: SlotLocation::Tier2Disk { physical_lba },
            is_dirty: true,
        }
    }

    pub fn is_ram(&self) -> bool {
        matches!(self.location, SlotLocation::Tier1Ram(_))
    }

    pub fn is_disk(&self) -> bool {
        matches!(self.location, SlotLocation::Tier2Disk { .. })
    }

    pub fn ram_data(&self) -> Option<&[u8; BLOCK_SIZE]> {
        match &self.location {
            SlotLocation::Tier1Ram(data) => Some(data),
            _ => None,
        }
    }

    pub fn ram_data_mut(&mut self) -> Option<&mut [u8; BLOCK_SIZE]> {
        match &mut self.location {
            SlotLocation::Tier1Ram(data) => Some(data),
            _ => None,
        }
    }

    /// Spills this slot from Tier 1 RAM to Tier 2 Disk, freeing the Non-Paged Pool buffer.
    pub fn spill_to_disk(&mut self, physical_lba: u64) {
        if let SlotLocation::Tier1Ram(_) = self.location {
            ALLOCATED_NONPAGED_BYTES.fetch_sub(BLOCK_SIZE, Ordering::SeqCst);
        }
        self.location = SlotLocation::Tier2Disk { physical_lba };
    }
}

impl Drop for CacheSlot {
    fn drop(&mut self) {
        if let SlotLocation::Tier1Ram(_) = self.location {
            ALLOCATED_NONPAGED_BYTES.fetch_sub(BLOCK_SIZE, Ordering::SeqCst);
        }
    }
}

/// Radix Tree Level 2 Table (1,024 slots pointing to 4 KB CacheSlots).
pub struct RadixL2Table {
    slots: [Option<CacheSlot>; L2_ENTRIES],
    dirty_count: usize,
}

impl RadixL2Table {
    pub fn new() -> Box<Self> {
        const INIT: Option<CacheSlot> = None;
        let table = Box::new(Self {
            slots: [INIT; L2_ENTRIES],
            dirty_count: 0,
        });

        let table_size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(table_size, Ordering::SeqCst);
        table
    }

    #[inline(always)]
    pub fn get(&self, l2_idx: usize) -> Option<&CacheSlot> {
        self.slots.get(l2_idx).and_then(|s| s.as_ref())
    }

    #[inline(always)]
    pub fn get_mut(&mut self, l2_idx: usize) -> Option<&mut CacheSlot> {
        self.slots.get_mut(l2_idx).and_then(|s| s.as_mut())
    }

    pub fn insert(&mut self, l2_idx: usize, slot: CacheSlot) {
        if let Some(target) = self.slots.get_mut(l2_idx) {
            if target.is_none() {
                self.dirty_count += 1;
            }
            *target = Some(slot);
        }
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty_count
    }
}

impl Drop for RadixL2Table {
    fn drop(&mut self) {
        let table_size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_sub(table_size, Ordering::SeqCst);
    }
}

/// Radix Tree Errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadixError {
    OutOfBounds { block_index: u64, max_blocks: u64 },
}

/// Two-Level Radix Tree translation table.
pub struct RadixTree {
    l1_table: [Option<Box<RadixL2Table>>; L1_ENTRIES],
    dirty_node_count: usize,
}

impl Default for RadixTree {
    fn default() -> Self {
        Self::new()
    }
}

impl RadixTree {
    pub fn new() -> Self {
        const INIT: Option<Box<RadixL2Table>> = None;
        Self {
            l1_table: [INIT; L1_ENTRIES],
            dirty_node_count: 0,
        }
    }

    #[inline(always)]
    fn split_index(block_index: u64) -> Result<(usize, usize), RadixError> {
        if block_index >= MAX_INDEXED_BLOCKS {
            return Err(RadixError::OutOfBounds {
                block_index,
                max_blocks: MAX_INDEXED_BLOCKS,
            });
        }
        let l2_idx = (block_index & L2_MASK) as usize;
        let l1_idx = ((block_index >> L2_BITS) & L1_MASK) as usize;
        Ok((l1_idx, l2_idx))
    }

    pub fn get(&self, block_index: u64) -> Result<Option<&CacheSlot>, RadixError> {
        let (l1_idx, l2_idx) = Self::split_index(block_index)?;
        if let Some(ref l2_table) = self.l1_table[l1_idx] {
            Ok(l2_table.get(l2_idx))
        } else {
            Ok(None)
        }
    }

    pub fn get_mut(&mut self, block_index: u64) -> Result<Option<&mut CacheSlot>, RadixError> {
        let (l1_idx, l2_idx) = Self::split_index(block_index)?;
        if let Some(ref mut l2_table) = self.l1_table[l1_idx] {
            Ok(l2_table.get_mut(l2_idx))
        } else {
            Ok(None)
        }
    }

    pub fn insert(&mut self, block_index: u64, slot: CacheSlot) -> Result<(), RadixError> {
        let (l1_idx, l2_idx) = Self::split_index(block_index)?;

        let l2_table = self.l1_table[l1_idx].get_or_insert_with(RadixL2Table::new);

        let previous_existed = l2_table.get(l2_idx).is_some();
        l2_table.insert(l2_idx, slot);

        if !previous_existed {
            self.dirty_node_count += 1;
        }

        Ok(())
    }

    /// Discards all cached blocks instantaneously (instant rollback).
    pub fn clear(&mut self) {
        for slot in self.l1_table.iter_mut() {
            *slot = None;
        }
        self.dirty_node_count = 0;
    }

    #[inline(always)]
    pub fn dirty_count(&self) -> usize {
        self.dirty_node_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static ALLOC_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_sector_to_block_conversions() {
        assert_eq!(SectorLba(0).to_block_index(), 0);
        assert_eq!(SectorLba(7).to_block_index(), 0);
        assert_eq!(SectorLba(8).to_block_index(), 1);
        assert_eq!(SectorLba(15).to_block_index(), 1);
        assert_eq!(SectorLba(16).to_block_index(), 2);

        assert_eq!(SectorLba(0).byte_offset_in_block(), 0);
        assert_eq!(SectorLba(1).byte_offset_in_block(), 512);
        assert_eq!(SectorLba(7).byte_offset_in_block(), 3584);
        assert_eq!(SectorLba(8).byte_offset_in_block(), 0);
    }

    #[test]
    fn test_block_extents_single_sector() {
        let extents = calculate_block_extents(SectorLba(0), 1);
        assert_eq!(extents.len(), 1);
        assert_eq!(
            extents[0],
            BlockExtent {
                block_index: 0,
                block_offset: 0,
                length: 512,
                buffer_offset: 0,
            }
        );

        let extents_middle = calculate_block_extents(SectorLba(3), 2);
        assert_eq!(extents_middle.len(), 1);
        assert_eq!(
            extents_middle[0],
            BlockExtent {
                block_index: 0,
                block_offset: 1536,
                length: 1024,
                buffer_offset: 0,
            }
        );
    }

    #[test]
    fn test_block_extents_spanning_blocks() {
        // Sectors 6 to 10 (crosses block 0 and block 1)
        let extents = calculate_block_extents(SectorLba(6), 4);
        assert_eq!(extents.len(), 2);
        // Block 0: sectors 6..8 (2 sectors = 1024 bytes)
        assert_eq!(
            extents[0],
            BlockExtent {
                block_index: 0,
                block_offset: 3072,
                length: 1024,
                buffer_offset: 0,
            }
        );
        // Block 1: sectors 8..10 (2 sectors = 1024 bytes)
        assert_eq!(
            extents[1],
            BlockExtent {
                block_index: 1,
                block_offset: 0,
                length: 1024,
                buffer_offset: 1024,
            }
        );
    }

    #[test]
    fn test_radix_tree_roundtrip_and_boundary_crossings() {
        let _lock = ALLOC_TEST_MUTEX.lock().unwrap();
        let initial_alloc = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
        let mut tree = RadixTree::new();

        let mut sample_data_0 = [0xAAu8; BLOCK_SIZE];
        sample_data_0[0] = 0x11;
        sample_data_0[4095] = 0x22;

        let mut sample_data_boundary = [0xBBu8; BLOCK_SIZE];
        sample_data_boundary[0] = 0x33;

        // Block 0 (L1 = 0, L2 = 0)
        tree.insert(0, CacheSlot::new(&sample_data_0)).unwrap();
        assert_eq!(tree.dirty_count(), 1);

        // Block 1023 (L1 = 0, L2 = 1023)
        tree.insert(1023, CacheSlot::new(&sample_data_boundary)).unwrap();
        assert_eq!(tree.dirty_count(), 2);

        // Block 1024 (L1 = 1, L2 = 0) -> Requires second L2 table allocation
        tree.insert(1024, CacheSlot::new(&sample_data_boundary)).unwrap();
        assert_eq!(tree.dirty_count(), 3);

        // Retrieve and verify data
        let slot_0 = tree.get(0).unwrap().expect("slot 0 must exist");
        let data_0 = slot_0.ram_data().expect("must be RAM");
        assert_eq!(data_0[0], 0x11);
        assert_eq!(data_0[4095], 0x22);

        let slot_1024 = tree.get(1024).unwrap().expect("slot 1024 must exist");
        let data_1024 = slot_1024.ram_data().expect("must be RAM");
        assert_eq!(data_1024[0], 0x33);

        // Verify non-existent slot
        assert!(tree.get(500).unwrap().is_none());

        // Instant Rollback (clear)
        tree.clear();
        assert_eq!(tree.dirty_count(), 0);
        assert!(tree.get(0).unwrap().is_none());
        assert!(tree.get(1024).unwrap().is_none());

        // Drop tree and verify zero leak
        drop(tree);
        let final_alloc = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
        assert_eq!(initial_alloc, final_alloc, "All non-paged allocations must be freed");
    }

    #[test]
    fn test_radix_tree_slot_spill_to_disk() {
        let _lock = ALLOC_TEST_MUTEX.lock().unwrap();
        let mut tree = RadixTree::new();
        let dummy = [0x77u8; BLOCK_SIZE];

        tree.insert(5, CacheSlot::new_ram(&dummy)).unwrap();
        assert!(tree.get(5).unwrap().unwrap().is_ram());

        // Spill slot 5 to physical LBA 20480
        let slot_mut = tree.get_mut(5).unwrap().unwrap();
        slot_mut.spill_to_disk(20480);
        assert!(slot_mut.is_disk());
        assert_eq!(
            slot_mut.location,
            SlotLocation::Tier2Disk { physical_lba: 20480 }
        );

        drop(tree);
    }

    #[test]
    fn test_radix_tree_out_of_bounds() {
        let mut tree = RadixTree::new();
        let dummy = [0u8; BLOCK_SIZE];

        let err = tree.insert(MAX_INDEXED_BLOCKS, CacheSlot::new(&dummy)).unwrap_err();
        assert_eq!(
            err,
            RadixError::OutOfBounds {
                block_index: MAX_INDEXED_BLOCKS,
                max_blocks: MAX_INDEXED_BLOCKS,
            }
        );

        let err_get = tree.get(MAX_INDEXED_BLOCKS + 100).unwrap_err();
        assert_eq!(
            err_get,
            RadixError::OutOfBounds {
                block_index: MAX_INDEXED_BLOCKS + 100,
                max_blocks: MAX_INDEXED_BLOCKS,
            }
        );
    }
}
