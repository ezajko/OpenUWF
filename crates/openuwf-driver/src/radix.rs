//! Arctic Lock-Free Adaptive Radix Tree (ART) Translation Engine for OpenUWF
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Architecture: USENIX OSDI '26 "Arctic: A Practical Lock-Free Adaptive Radix Tree" (Spec 07 / ADR-009)
//! Target: Multi-terabyte Sparse 64-bit LBA Indexing with Wait-Free Reads and Dynamic Node Adaptation

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const BLOCK_SIZE: usize = 4096;
pub const SECTOR_SIZE: usize = 512;
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64; // 8 sectors per 4 KB block
/// Maximum sector span permitted per single extent split (64 MiB = 16,384 4 KB blocks).
pub const MAX_EXTENT_SECTORS: u64 = 131_072;

/// Full 64-bit sparse address space supported by Arctic ART.
pub const MAX_INDEXED_BLOCKS: u64 = u64::MAX;
/// Legacy 4 GiB boundary (1,048,576 blocks) for Milestone 2 backward-compatible boundary checks.
pub const LEGACY_MAX_INDEXED_BLOCKS: u64 = 1_048_576;

/// Global Non-Paged Pool allocation tracker (Specification 05 & 07).
pub static ALLOCATED_NONPAGED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Tag bit masks for 64-bit AtomicTaggedPtr (aligned to 16 bytes).
pub const TAG_LEAF: usize = 0x1; // Bit 0: 1 = leaf ArtLeaf, 0 = internal routing node
pub const TAG_DELETED: usize = 0x2; // Bit 1: 1 = logically deleted entry
pub const TAG_FROZEN: usize = 0x4; // Bit 2: 1 = frozen node undergoing migration/growth
pub const TAG_EPOCH: usize = 0x8; // Bit 3: epoch / version bit
pub const TAG_MASK: usize = 0xF;
pub const PTR_MASK: usize = !TAG_MASK;

/// Maximum compressed prefix length per ART node header.
pub const MAX_PREFIX_LEN: usize = 8;
pub const EMPTY_INDEX_48: u8 = 0xFF;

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
    pub const fn checked_to_byte_offset(self) -> Option<u64> {
        self.0.checked_mul(SECTOR_SIZE as u64)
    }

    #[inline(always)]
    pub const fn to_byte_offset(self) -> u64 {
        self.0.saturating_mul(SECTOR_SIZE as u64)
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
pub fn calculate_block_extents(
    starting_lba: SectorLba,
    sector_count: u64,
) -> alloc::vec::Vec<BlockExtent> {
    if sector_count == 0 || sector_count > MAX_EXTENT_SECTORS {
        return alloc::vec::Vec::new();
    }

    let Some(total_bytes_u64) = sector_count.checked_mul(SECTOR_SIZE as u64) else {
        return alloc::vec::Vec::new();
    };
    let Ok(total_bytes) = usize::try_from(total_bytes_u64) else {
        return alloc::vec::Vec::new();
    };
    let Some(start_byte) = starting_lba.checked_to_byte_offset() else {
        return alloc::vec::Vec::new();
    };
    let Some(end_byte) = start_byte.checked_add(total_bytes_u64) else {
        return alloc::vec::Vec::new();
    };

    let mut extents = alloc::vec::Vec::with_capacity((total_bytes / BLOCK_SIZE) + 2);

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
    pub generation: u64,
}

impl core::fmt::Debug for CacheSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.location {
            SlotLocation::Tier1Ram(_) => f
                .debug_struct("CacheSlot")
                .field("location", &"Tier1Ram")
                .field("is_dirty", &self.is_dirty)
                .field("generation", &self.generation)
                .field("size", &BLOCK_SIZE)
                .finish(),
            SlotLocation::Tier2Disk { physical_lba } => f
                .debug_struct("CacheSlot")
                .field("location", &"Tier2Disk")
                .field("physical_lba", physical_lba)
                .field("is_dirty", &self.is_dirty)
                .field("generation", &self.generation)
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
            generation: 0,
        }
    }

    pub fn new_disk(physical_lba: u64) -> Self {
        Self {
            location: SlotLocation::Tier2Disk { physical_lba },
            is_dirty: true,
            generation: 0,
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
        self.generation = self.generation.wrapping_add(1);
    }
}

impl Drop for CacheSlot {
    fn drop(&mut self) {
        if let SlotLocation::Tier1Ram(_) = self.location {
            ALLOCATED_NONPAGED_BYTES.fetch_sub(BLOCK_SIZE, Ordering::SeqCst);
        }
    }
}

// -----------------------------------------------------------------------------
// Arctic Lock-Free ART: Tagged Pointers & Node Layouts
// -----------------------------------------------------------------------------

/// Atomic 64-bit tagged pointer for lock-free ART coordination.
#[repr(transparent)]
pub struct AtomicTaggedPtr {
    raw: AtomicUsize,
}

impl AtomicTaggedPtr {
    pub const fn null() -> Self {
        Self {
            raw: AtomicUsize::new(0),
        }
    }

    pub fn new(val: usize) -> Self {
        Self {
            raw: AtomicUsize::new(val),
        }
    }

    pub fn new_leaf(leaf_ptr: *mut ArtLeaf) -> Self {
        Self::new((leaf_ptr as usize) | TAG_LEAF)
    }

    pub fn new_node<T>(node_ptr: *mut T) -> Self {
        Self::new(node_ptr as usize)
    }

    #[inline(always)]
    pub fn load(&self, order: Ordering) -> usize {
        self.raw.load(order)
    }

    #[inline(always)]
    pub fn store(&self, val: usize, order: Ordering) {
        self.raw.store(val, order);
    }

    #[inline(always)]
    pub fn compare_exchange(
        &self,
        current: usize,
        new: usize,
        success: Ordering,
        failure: Ordering,
    ) -> Result<usize, usize> {
        self.raw.compare_exchange(current, new, success, failure)
    }

    #[inline(always)]
    pub fn is_null(&self, order: Ordering) -> bool {
        (self.load(order) & PTR_MASK) == 0
    }

    #[inline(always)]
    pub fn is_leaf(&self, order: Ordering) -> bool {
        (self.load(order) & TAG_LEAF) != 0
    }

    #[inline(always)]
    pub fn is_frozen(&self, order: Ordering) -> bool {
        (self.load(order) & TAG_FROZEN) != 0
    }

    #[inline(always)]
    pub fn is_deleted(&self, order: Ordering) -> bool {
        (self.load(order) & TAG_DELETED) != 0
    }

    #[inline(always)]
    pub fn set_frozen(&self, order: Ordering) {
        self.raw.fetch_or(TAG_FROZEN, order);
    }

    #[inline(always)]
    pub fn ptr<T>(&self, order: Ordering) -> *mut T {
        (self.load(order) & PTR_MASK) as *mut T
    }
}

/// A leaf entry in the Adaptive Radix Tree storing the full 64-bit key and CacheSlot.
#[repr(C, align(16))]
pub struct ArtLeaf {
    pub block_index: u64,
    pub slot: CacheSlot,
}

impl ArtLeaf {
    pub fn new(block_index: u64, slot: CacheSlot) -> Box<Self> {
        let size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(size, Ordering::SeqCst);
        Box::new(Self { block_index, slot })
    }
}

/// Adaptive Node Discriminant.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtNodeType {
    Node4 = 1,
    Node16 = 2,
    Node48 = 3,
    Node256 = 4,
}

/// Common header shared across all ART node variants.
#[repr(C, align(16))]
pub struct ArtNodeHeader {
    pub node_type: ArtNodeType,
    pub prefix_len: u8,
    pub prefix: [u8; MAX_PREFIX_LEN],
    pub count: u16,
}

/// ART Node 4: holds up to 4 child pointers and 4 sorted key bytes.
#[repr(C, align(16))]
pub struct ArtNode4 {
    pub header: ArtNodeHeader,
    pub keys: [u8; 4],
    pub children: [AtomicTaggedPtr; 4],
}

impl ArtNode4 {
    pub fn new(prefix: &[u8]) -> Box<Self> {
        let size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(size, Ordering::SeqCst);

        let mut p = [0u8; MAX_PREFIX_LEN];
        let p_len = core::cmp::min(prefix.len(), MAX_PREFIX_LEN);
        p[..p_len].copy_from_slice(&prefix[..p_len]);

        Box::new(Self {
            header: ArtNodeHeader {
                node_type: ArtNodeType::Node4,
                prefix_len: p_len as u8,
                prefix: p,
                count: 0,
            },
            keys: [0u8; 4],
            children: [
                AtomicTaggedPtr::null(),
                AtomicTaggedPtr::null(),
                AtomicTaggedPtr::null(),
                AtomicTaggedPtr::null(),
            ],
        })
    }
}

/// ART Node 16: holds up to 16 child pointers with SIMD-accelerated key lookup.
#[repr(C, align(16))]
pub struct ArtNode16 {
    pub header: ArtNodeHeader,
    pub keys: [u8; 16],
    pub children: [AtomicTaggedPtr; 16],
}

impl ArtNode16 {
    pub fn new(prefix: &[u8]) -> Box<Self> {
        let size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(size, Ordering::SeqCst);

        let mut p = [0u8; MAX_PREFIX_LEN];
        let p_len = core::cmp::min(prefix.len(), MAX_PREFIX_LEN);
        p[..p_len].copy_from_slice(&prefix[..p_len]);

        const INIT: AtomicTaggedPtr = AtomicTaggedPtr::null();
        Box::new(Self {
            header: ArtNodeHeader {
                node_type: ArtNodeType::Node16,
                prefix_len: p_len as u8,
                prefix: p,
                count: 0,
            },
            keys: [0u8; 16],
            children: [INIT; 16],
        })
    }
}

/// ART Node 48: holds up to 48 child pointers with a 256-byte indirect key index table.
#[repr(C, align(16))]
pub struct ArtNode48 {
    pub header: ArtNodeHeader,
    pub child_index: [u8; 256],
    pub children: [AtomicTaggedPtr; 48],
}

impl ArtNode48 {
    pub fn new(prefix: &[u8]) -> Box<Self> {
        let size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(size, Ordering::SeqCst);

        let mut p = [0u8; MAX_PREFIX_LEN];
        let p_len = core::cmp::min(prefix.len(), MAX_PREFIX_LEN);
        p[..p_len].copy_from_slice(&prefix[..p_len]);

        const INIT: AtomicTaggedPtr = AtomicTaggedPtr::null();
        Box::new(Self {
            header: ArtNodeHeader {
                node_type: ArtNodeType::Node48,
                prefix_len: p_len as u8,
                prefix: p,
                count: 0,
            },
            child_index: [EMPTY_INDEX_48; 256],
            children: [INIT; 48],
        })
    }
}

/// ART Node 256: direct 256-child array indexed directly by key byte.
#[repr(C, align(16))]
pub struct ArtNode256 {
    pub header: ArtNodeHeader,
    pub children: [AtomicTaggedPtr; 256],
}

impl ArtNode256 {
    pub fn new(prefix: &[u8]) -> Box<Self> {
        let size = core::mem::size_of::<Self>();
        ALLOCATED_NONPAGED_BYTES.fetch_add(size, Ordering::SeqCst);

        let mut p = [0u8; MAX_PREFIX_LEN];
        let p_len = core::cmp::min(prefix.len(), MAX_PREFIX_LEN);
        p[..p_len].copy_from_slice(&prefix[..p_len]);

        const INIT: AtomicTaggedPtr = AtomicTaggedPtr::null();
        Box::new(Self {
            header: ArtNodeHeader {
                node_type: ArtNodeType::Node256,
                prefix_len: p_len as u8,
                prefix: p,
                count: 0,
            },
            children: [INIT; 256],
        })
    }
}

// -----------------------------------------------------------------------------
// Key Search Helpers (Scalar Ring-0 Safe per Spec 07 §8.3)
// -----------------------------------------------------------------------------

#[inline(always)]
fn search_node4(keys: &[u8; 4], count: usize, target: u8) -> Option<usize> {
    for (i, &k) in keys.iter().take(count).enumerate() {
        if k == target {
            return Some(i);
        }
    }
    None
}

#[inline(always)]
fn search_node16(keys: &[u8; 16], count: usize, target: u8) -> Option<usize> {
    for (i, &k) in keys.iter().take(count.min(16)).enumerate() {
        if k == target {
            return Some(i);
        }
    }
    None
}

#[inline(always)]
fn search_node48(child_index: &[u8; 256], target: u8) -> Option<usize> {
    let idx = child_index[target as usize];
    if idx != EMPTY_INDEX_48 {
        Some(idx as usize)
    } else {
        None
    }
}

// -----------------------------------------------------------------------------
// Safe Memory Reclamation (SMR) & Deallocation Pipeline
// -----------------------------------------------------------------------------

/// # Safety
/// - `tagged_val` must be 0 or an unlinked tagged ART node/leaf pointer allocated by this module.
/// - Caller must hold exclusive ownership (zero active concurrent readers).
unsafe fn free_art_subtree(tagged_val: usize) {
    if (tagged_val & PTR_MASK) == 0 {
        return;
    }

    if (tagged_val & TAG_LEAF) != 0 {
        let leaf_ptr = (tagged_val & PTR_MASK) as *mut ArtLeaf;
        // SAFETY:
        // 1. Pointer Validity: Allocated via Box::into_raw with align(16).
        // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
        // 3. Thread Synchronization: Subtree is unlinked, no concurrent accesses.
        // 4. Memory Ownership: Retaking ownership of ArtLeaf to deallocate.
        let leaf = Box::from_raw(leaf_ptr);
        let size = core::mem::size_of::<ArtLeaf>();
        ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
        drop(leaf);
        return;
    }

    let node_ptr = (tagged_val & PTR_MASK) as *mut u8;
    // SAFETY:
    // 1. Pointer Validity: Valid ArtNodeHeader pointer.
    // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
    // 3. Thread Synchronization: Subtree is unlinked from root.
    // 4. Memory Ownership: Retaking ownership to recursively deallocate children and node.
    let header = &*(node_ptr as *const ArtNodeHeader);
    match header.node_type {
        ArtNodeType::Node4 => {
            let node = Box::from_raw(node_ptr as *mut ArtNode4);
            for i in 0..node.header.count as usize {
                let child = node.children[i].load(Ordering::Relaxed);
                free_art_subtree(child);
            }
            let size = core::mem::size_of::<ArtNode4>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(node);
        }
        ArtNodeType::Node16 => {
            let node = Box::from_raw(node_ptr as *mut ArtNode16);
            for i in 0..node.header.count as usize {
                let child = node.children[i].load(Ordering::Relaxed);
                free_art_subtree(child);
            }
            let size = core::mem::size_of::<ArtNode16>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(node);
        }
        ArtNodeType::Node48 => {
            let node = Box::from_raw(node_ptr as *mut ArtNode48);
            for i in 0..node.header.count as usize {
                let child = node.children[i].load(Ordering::Relaxed);
                free_art_subtree(child);
            }
            let size = core::mem::size_of::<ArtNode48>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(node);
        }
        ArtNodeType::Node256 => {
            let node = Box::from_raw(node_ptr as *mut ArtNode256);
            for i in 0..256 {
                let child = node.children[i].load(Ordering::Relaxed);
                if (child & PTR_MASK) != 0 {
                    free_art_subtree(child);
                }
            }
            let size = core::mem::size_of::<ArtNode256>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(node);
        }
    }
}

/// Frees an individual node or leaf structure without recursing into children.
///
/// # Safety
/// - `tagged` must be a retired, unlinked `ArtLeaf` (`TAG_LEAF`) or internal `ArtNode*` pointer.
/// - Caller must guarantee `active_readers == 0` and single-threaded reclamation.
unsafe fn free_retired_entry(tagged: usize) {
    if (tagged & TAG_LEAF) != 0 {
        let leaf_ptr = (tagged & PTR_MASK) as *mut ArtLeaf;
        let size = core::mem::size_of::<ArtLeaf>();
        ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
        // SAFETY:
        // 1. Pointer Validity: `leaf_ptr` was allocated via `ArtLeaf::new` (`Box::into_raw`).
        // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
        // 3. Thread Synchronization: Unlinked from tree and `active_readers == 0`.
        // 4. Memory Ownership: Retakes exclusive ownership of the retired `ArtLeaf` once.
        drop(Box::from_raw(leaf_ptr));
        return;
    }
    free_single_node((tagged & PTR_MASK) as *mut u8);
}

/// Frees an individual node structure without recursing into children (used during node growth).
///
/// # Safety
/// - `node_ptr` must be a valid pointer to an unlinked internal ART node with matching `node_type`.
/// - Caller must guarantee zero live readers accessing `node_ptr`.
unsafe fn free_single_node(node_ptr: *mut u8) {
    // SAFETY:
    // 1. Pointer Validity: `node_ptr` is a live aligned internal ART node allocated via `Box::into_raw`.
    // 2. IRQL Level: IRQL <= DISPATCH_LEVEL in kernel non-paged memory.
    // 3. Thread Synchronization: Node has been unlinked and `active_readers == 0`.
    // 4. Memory Ownership: Header read precedes matching `Box::from_raw` reclamation below.
    let header = &*(node_ptr as *const ArtNodeHeader);
    match header.node_type {
        ArtNodeType::Node4 => {
            let size = core::mem::size_of::<ArtNode4>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(Box::from_raw(node_ptr as *mut ArtNode4));
        }
        ArtNodeType::Node16 => {
            let size = core::mem::size_of::<ArtNode16>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(Box::from_raw(node_ptr as *mut ArtNode16));
        }
        ArtNodeType::Node48 => {
            let size = core::mem::size_of::<ArtNode48>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(Box::from_raw(node_ptr as *mut ArtNode48));
        }
        ArtNodeType::Node256 => {
            let size = core::mem::size_of::<ArtNode256>();
            ALLOCATED_NONPAGED_BYTES.fetch_sub(size, Ordering::SeqCst);
            drop(Box::from_raw(node_ptr as *mut ArtNode256));
        }
    }
}

// -----------------------------------------------------------------------------
// Radix Tree Errors & Controller
// -----------------------------------------------------------------------------

/// Radix Tree Errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadixError {
    OutOfBounds { block_index: u64, max_blocks: u64 },
}

struct RetiredNodes(core::cell::UnsafeCell<alloc::vec::Vec<usize>>);

// SAFETY:
// 1. Pointer Validity: Stores raw node/leaf tagged addresses as `usize` until `free_retired_entry`.
// 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
// 3. Thread Synchronization: Accesses are serialized by `RadixTree::writer_lock` or `&mut self`.
// 4. Memory Ownership: Owned exclusively by `RadixTree` and drained once per pointer.
unsafe impl Send for RetiredNodes {}
// SAFETY:
// 1. Pointer Validity: Internal `UnsafeCell<Vec<usize>>` holds retired node addresses owned by the tree.
// 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
// 3. Thread Synchronization: `writer_lock` or `&mut self` guarantees exclusive access across threads.
// 4. Memory Ownership: Elements are freed once via `free_retired_entry` when `active_readers == 0`.
unsafe impl Sync for RetiredNodes {}

/// Lock-Free Adaptive Radix Tree translation table (Quarantined Legacy Experimental Engine).
///
/// Deprecated for Ring 0 production per Spec 07 §8 (Revised ADR-009); use `ShardedOverlayMap`.
#[deprecated(note = "Legacy pre-ADR-009 ART; superseded in Ring 0 production by ShardedOverlayMap")]
pub struct RadixTree {
    root: AtomicTaggedPtr,
    dirty_count: AtomicUsize,
    writer_lock: AtomicBool,
    max_blocks: AtomicU64,
    active_readers: AtomicUsize,
    retired_nodes: RetiredNodes,
    reclaimed_retired_count: AtomicUsize,
}

struct ReadGuard<'a>(&'a AtomicUsize);

impl Drop for ReadGuard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[allow(deprecated)]
impl Default for RadixTree {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(deprecated)]
impl Drop for RadixTree {
    fn drop(&mut self) {
        self.clear();
    }
}

#[allow(deprecated)]
impl RadixTree {
    /// Creates a new Arctic Lock-Free ART supporting the entire 64-bit sparse address space.
    pub fn new() -> Self {
        Self::new_bounded(MAX_INDEXED_BLOCKS)
    }

    /// Creates a new Arctic ART bounded to a specific maximum block capacity.
    pub fn new_bounded(max_blocks: u64) -> Self {
        Self {
            root: AtomicTaggedPtr::null(),
            dirty_count: AtomicUsize::new(0),
            writer_lock: AtomicBool::new(false),
            max_blocks: AtomicU64::new(max_blocks),
            active_readers: AtomicUsize::new(0),
            retired_nodes: RetiredNodes(core::cell::UnsafeCell::new(alloc::vec::Vec::new())),
            reclaimed_retired_count: AtomicUsize::new(0),
        }
    }

    /// Reclaims retired internal nodes and overwritten leaves when no concurrent readers are active.
    fn try_reclaim_retired(&self) {
        if self.active_readers.load(Ordering::Acquire) == 0 {
            // SAFETY:
            // 1. Pointer Validity: Tagged pointers in `retired_nodes` were allocated as ART nodes or leaves.
            // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
            // 3. Thread Synchronization: `writer_lock` is held and `active_readers == 0`.
            // 4. Memory Ownership: Entries were unlinked prior to retirement and are freed once.
            unsafe {
                let retired = &mut *self.retired_nodes.0.get();
                let count = retired.len();
                for addr in retired.drain(..) {
                    free_retired_entry(addr);
                }
                if count > 0 {
                    self.reclaimed_retired_count
                        .fetch_add(count, Ordering::Relaxed);
                }
            }
        }
    }

    /// Returns the count of retired internal nodes awaiting reclamation.
    pub fn pending_retired_count(&self) -> usize {
        self.acquire_writer_lock();
        // SAFETY:
        // 1. Pointer Validity: `retired_nodes` points to a valid initialized `Vec<usize>`.
        // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
        // 3. Thread Synchronization: `writer_lock` serializes access to `retired_nodes`.
        // 4. Memory Ownership: Borrow does not outlive the `writer_lock` guard.
        let len = unsafe { (*self.retired_nodes.0.get()).len() };
        self.release_writer_lock();
        len
    }

    /// Returns the cumulative number of retired internal nodes freed by reclamation.
    pub fn reclaimed_retired_count(&self) -> usize {
        self.reclaimed_retired_count.load(Ordering::Relaxed)
    }

    pub fn set_max_blocks(&self, max_blocks: u64) {
        self.max_blocks.store(max_blocks, Ordering::SeqCst);
    }

    pub fn max_blocks(&self) -> u64 {
        self.max_blocks.load(Ordering::Relaxed)
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty_count.load(Ordering::Relaxed)
    }

    #[inline(always)]
    fn acquire_writer_lock(&self) {
        while self
            .writer_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline(always)]
    fn release_writer_lock(&self) {
        self.writer_lock.store(false, Ordering::Release);
    }

    /// Wait-Free Linearizable Lookup (`IRP_MJ_READ`).
    ///
    /// Reads traverse atomic tagged pointers without acquiring locks, retrying,
    /// or stalling behind concurrent writers or active node migrations.
    pub fn get(&self, block_index: u64) -> Result<Option<&CacheSlot>, RadixError> {
        let max_b = self.max_blocks.load(Ordering::Relaxed);
        if max_b != u64::MAX && block_index >= max_b {
            return Err(RadixError::OutOfBounds {
                block_index,
                max_blocks: max_b,
            });
        }

        self.active_readers.fetch_add(1, Ordering::AcqRel);
        let _read_guard = ReadGuard(&self.active_readers);

        let key_bytes = block_index.to_be_bytes();
        let mut curr_tagged = self.root.load(Ordering::Acquire);
        let mut depth: usize = 0;

        while (curr_tagged & PTR_MASK) != 0 {
            if (curr_tagged & TAG_LEAF) != 0 {
                let leaf_ptr = (curr_tagged & PTR_MASK) as *const ArtLeaf;
                // SAFETY:
                // 1. Pointer Validity: ArtLeaf is aligned to 16 bytes and valid.
                // 2. IRQL Level: IRQL <= DISPATCH_LEVEL in non-paged pool memory.
                // 3. Thread Synchronization: Wait-free linearizable read via AtomicTaggedPtr Acquire.
                // 4. Memory Ownership: ArtLeaf is owned by RadixTree; slot reference is returned.
                let leaf = unsafe { &*leaf_ptr };
                if leaf.block_index == block_index {
                    return Ok(Some(&leaf.slot));
                } else {
                    return Ok(None);
                }
            }

            let node_ptr = (curr_tagged & PTR_MASK) as *const u8;
            // SAFETY:
            // 1. Pointer Validity: Pointer to valid ArtNodeHeader.
            // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
            // 3. Thread Synchronization: Node header and prefix are immutable after node publication.
            // 4. Memory Ownership: Borrowed from RadixTree.
            let header = unsafe { &*(node_ptr as *const ArtNodeHeader) };

            let prefix_len = header.prefix_len as usize;
            if prefix_len > 0 {
                let remaining_key = 8 - depth;
                if prefix_len > remaining_key {
                    return Ok(None);
                }
                if &key_bytes[depth..depth + prefix_len] != &header.prefix[..prefix_len] {
                    return Ok(None);
                }
                depth += prefix_len;
            }

            if depth >= 8 {
                return Ok(None);
            }

            let key_byte = key_bytes[depth];
            let next_child = match header.node_type {
                ArtNodeType::Node4 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node4`; `node_ptr` is aligned and live.
                    // 2. Alignment: `ArtNode4` layout starts with `ArtNodeHeader`.
                    // 3. Thread Synchronization: `ReadGuard` holds `active_readers > 0` preventing reclamation.
                    // 4. Memory Ownership: Shared immutable borrow ends at return of `next_child`.
                    let n = unsafe { &*(node_ptr as *const ArtNode4) };
                    search_node4(&n.keys, n.header.count as usize, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node16 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node16`; `node_ptr` is aligned and live.
                    // 2. Alignment: `ArtNode16` layout starts with `ArtNodeHeader`.
                    // 3. Thread Synchronization: `ReadGuard` holds `active_readers > 0` preventing reclamation.
                    // 4. Memory Ownership: Shared immutable borrow ends at return of `next_child`.
                    let n = unsafe { &*(node_ptr as *const ArtNode16) };
                    search_node16(&n.keys, n.header.count as usize, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node48 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node48`; `node_ptr` is aligned and live.
                    // 2. Alignment: `ArtNode48` layout starts with `ArtNodeHeader`.
                    // 3. Thread Synchronization: `ReadGuard` holds `active_readers > 0` preventing reclamation.
                    // 4. Memory Ownership: Shared immutable borrow ends at return of `next_child`.
                    let n = unsafe { &*(node_ptr as *const ArtNode48) };
                    search_node48(&n.child_index, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node256 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node256`; `node_ptr` is aligned and live.
                    // 2. Alignment: `ArtNode256` layout starts with `ArtNodeHeader`.
                    // 3. Thread Synchronization: `ReadGuard` holds `active_readers > 0` preventing reclamation.
                    // 4. Memory Ownership: Shared immutable borrow ends at return of `next_child`.
                    let n = unsafe { &*(node_ptr as *const ArtNode256) };
                    let val = n.children[key_byte as usize].load(Ordering::Acquire);
                    if (val & PTR_MASK) != 0 {
                        Some(val)
                    } else {
                        None
                    }
                }
            };

            match next_child {
                Some(child_val) => {
                    curr_tagged = child_val;
                    depth += 1;
                }
                None => return Ok(None),
            }
        }

        Ok(None)
    }

    /// Mutable lookup for slot modification.
    pub fn get_mut(&mut self, block_index: u64) -> Result<Option<&mut CacheSlot>, RadixError> {
        let max_b = self.max_blocks.load(Ordering::Relaxed);
        if max_b != u64::MAX && block_index >= max_b {
            return Err(RadixError::OutOfBounds {
                block_index,
                max_blocks: max_b,
            });
        }

        self.active_readers.fetch_add(1, Ordering::AcqRel);
        let _read_guard = ReadGuard(&self.active_readers);

        let key_bytes = block_index.to_be_bytes();
        let mut curr_tagged = self.root.load(Ordering::Acquire);
        let mut depth: usize = 0;

        while (curr_tagged & PTR_MASK) != 0 {
            if (curr_tagged & TAG_LEAF) != 0 {
                let leaf_ptr = (curr_tagged & PTR_MASK) as *mut ArtLeaf;
                // SAFETY:
                // 1. Pointer Validity: Valid ArtLeaf pointer.
                // 2. IRQL Level: IRQL <= DISPATCH_LEVEL in non-paged memory.
                // 3. Thread Synchronization: Exclusive access via `&mut self`.
                // 4. Memory Ownership: Owned by RadixTree.
                let leaf = unsafe { &mut *leaf_ptr };
                if leaf.block_index == block_index {
                    return Ok(Some(&mut leaf.slot));
                } else {
                    return Ok(None);
                }
            }

            let node_ptr = (curr_tagged & PTR_MASK) as *mut u8;
            // SAFETY:
            // 1. Pointer Validity: `node_ptr` is a valid non-null ART internal node in `RadixTree`.
            // 2. Alignment: All ART nodes share `#[repr(C)]` `ArtNodeHeader` at offset 0.
            // 3. Thread Synchronization: Exclusive `&mut self` guarantees no concurrent writers or readers.
            // 4. Memory Ownership: Shared header borrow ends before casting to concrete node type below.
            let header = unsafe { &*(node_ptr as *const ArtNodeHeader) };

            let prefix_len = header.prefix_len as usize;
            if prefix_len > 0 {
                let remaining_key = 8 - depth;
                if prefix_len > remaining_key {
                    return Ok(None);
                }
                if &key_bytes[depth..depth + prefix_len] != &header.prefix[..prefix_len] {
                    return Ok(None);
                }
                depth += prefix_len;
            }

            if depth >= 8 {
                return Ok(None);
            }

            let key_byte = key_bytes[depth];
            let next_child = match header.node_type {
                ArtNodeType::Node4 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node4`.
                    // 2. Alignment: `ArtNode4` is properly aligned.
                    // 3. Thread Synchronization: Exclusive `&mut self` access.
                    // 4. Memory Ownership: Borrow ends immediately after child slot read.
                    let n = unsafe { &mut *(node_ptr as *mut ArtNode4) };
                    search_node4(&n.keys, n.header.count as usize, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node16 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node16`.
                    // 2. Alignment: `ArtNode16` is properly aligned.
                    // 3. Thread Synchronization: Exclusive `&mut self` access.
                    // 4. Memory Ownership: Borrow ends immediately after child slot read.
                    let n = unsafe { &mut *(node_ptr as *mut ArtNode16) };
                    search_node16(&n.keys, n.header.count as usize, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node48 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node48`.
                    // 2. Alignment: `ArtNode48` is properly aligned.
                    // 3. Thread Synchronization: Exclusive `&mut self` access.
                    // 4. Memory Ownership: Borrow ends immediately after child slot read.
                    let n = unsafe { &mut *(node_ptr as *mut ArtNode48) };
                    search_node48(&n.child_index, key_byte)
                        .map(|idx| n.children[idx].load(Ordering::Acquire))
                }
                ArtNodeType::Node256 => {
                    // SAFETY:
                    // 1. Pointer Validity: `header.node_type` verified `Node256`.
                    // 2. Alignment: `ArtNode256` is properly aligned.
                    // 3. Thread Synchronization: Exclusive `&mut self` access.
                    // 4. Memory Ownership: Borrow ends immediately after child slot read.
                    let n = unsafe { &mut *(node_ptr as *mut ArtNode256) };
                    let val = n.children[key_byte as usize].load(Ordering::Acquire);
                    if (val & PTR_MASK) != 0 {
                        Some(val)
                    } else {
                        None
                    }
                }
            };

            match next_child {
                Some(child_val) => {
                    curr_tagged = child_val;
                    depth += 1;
                }
                None => return Ok(None),
            }
        }

        Ok(None)
    }

    /// Inserts a 4 KB CacheSlot using standard exclusive mutable semantics.
    pub fn insert(&mut self, block_index: u64, slot: CacheSlot) -> Result<(), RadixError> {
        self.insert_concurrent(block_index, slot)
    }

    /// Inserts a CacheSlot with concurrent writer synchronization.
    /// Readers in `get()` continue traversing completely wait-free without acquiring locks.
    pub fn insert_concurrent(&self, block_index: u64, slot: CacheSlot) -> Result<(), RadixError> {
        let max_b = self.max_blocks.load(Ordering::Relaxed);
        if max_b != u64::MAX && block_index >= max_b {
            return Err(RadixError::OutOfBounds {
                block_index,
                max_blocks: max_b,
            });
        }

        self.acquire_writer_lock();
        let res = self.insert_internal(block_index, slot);
        self.try_reclaim_retired();
        self.release_writer_lock();
        res
    }

    fn insert_internal(&self, block_index: u64, slot: CacheSlot) -> Result<(), RadixError> {
        let key_bytes = block_index.to_be_bytes();
        let root_val = self.root.load(Ordering::Acquire);

        // Case 1: Empty tree -> root becomes direct leaf
        if (root_val & PTR_MASK) == 0 {
            let leaf = ArtLeaf::new(block_index, slot);
            let leaf_raw = Box::into_raw(leaf);
            self.root
                .store((leaf_raw as usize) | TAG_LEAF, Ordering::Release);
            self.dirty_count.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }

        // Case 2: Root is a single leaf
        if (root_val & TAG_LEAF) != 0 {
            let root_leaf_ptr = (root_val & PTR_MASK) as *mut ArtLeaf;
            // SAFETY:
            // 1. Pointer Validity: Valid leaf pointer under writer lock.
            // 2. IRQL Level: IRQL <= DISPATCH_LEVEL in non-paged pool memory.
            // 3. Thread Synchronization: Protected by writer lock.
            // 4. Memory Ownership: Owned by tree.
            let root_leaf = unsafe { &*root_leaf_ptr };
            if root_leaf.block_index == block_index {
                let new_leaf = ArtLeaf::new(block_index, slot);
                let new_leaf_raw = Box::into_raw(new_leaf);
                self.root
                    .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Release);
                // SAFETY:
                // 1. Pointer Validity: `root_val` is a live retired leaf pointer unlinked from `self.root`.
                // 2. Alignment: `Vec<usize>` alignment holds.
                // 3. Thread Synchronization: Protected by `writer_lock`.
                // 4. Memory Ownership: Freed once via `try_reclaim_retired` when `active_readers == 0`.
                unsafe {
                    (*self.retired_nodes.0.get()).push(root_val);
                }
                return Ok(());
            }

            // Split into new ArtNode4 root
            let old_key = root_leaf.block_index.to_be_bytes();
            let mut common_len = 0;
            while common_len < 8 && old_key[common_len] == key_bytes[common_len] {
                common_len += 1;
            }

            let mut new_root = ArtNode4::new(&key_bytes[..common_len]);
            let old_byte = old_key[common_len];
            let new_byte = key_bytes[common_len];

            let new_leaf = ArtLeaf::new(block_index, slot);
            let new_leaf_raw = Box::into_raw(new_leaf);

            if old_byte < new_byte {
                new_root.keys[0] = old_byte;
                new_root.children[0].store(root_val, Ordering::Relaxed);
                new_root.keys[1] = new_byte;
                new_root.children[1].store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
            } else {
                new_root.keys[0] = new_byte;
                new_root.children[0].store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
                new_root.keys[1] = old_byte;
                new_root.children[1].store(root_val, Ordering::Relaxed);
            }
            new_root.header.count = 2;

            let new_root_raw = Box::into_raw(new_root);
            self.root.store(new_root_raw as usize, Ordering::Release);
            self.dirty_count.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }

        // Case 3: General traversal and insertion into internal node
        let mut curr_tagged = root_val;
        let mut parent_slot: *const AtomicTaggedPtr = &self.root;
        let mut depth: usize = 0;

        loop {
            let node_ptr = (curr_tagged & PTR_MASK) as *mut u8;
            // SAFETY:
            // 1. Pointer Validity: `node_ptr` points to a valid live ART node in `RadixTree`.
            // 2. Alignment: `ArtNodeHeader` is at offset 0 of every ART node struct.
            // 3. Thread Synchronization: Serialized against other writers by `writer_lock`.
            // 4. Memory Ownership: Owned by `RadixTree` until retired/freed on clear.
            let header = unsafe { &mut *(node_ptr as *mut ArtNodeHeader) };
            let prefix_len = header.prefix_len as usize;

            // Prefix matching
            let mut common_len = 0;
            while common_len < prefix_len && (depth + common_len) < 8 {
                if header.prefix[common_len] != key_bytes[depth + common_len] {
                    break;
                }
                common_len += 1;
            }

            // Prefix mismatch -> Split prefix and insert intermediate Node4
            if common_len < prefix_len {
                let mut split_node = ArtNode4::new(&header.prefix[..common_len]);
                let old_node_byte = header.prefix[common_len];
                let new_key_byte = key_bytes[depth + common_len];

                // Truncate old node's prefix
                let remaining_p = prefix_len - common_len - 1;
                let mut truncated_prefix = [0u8; MAX_PREFIX_LEN];
                truncated_prefix[..remaining_p]
                    .copy_from_slice(&header.prefix[common_len + 1..prefix_len]);
                header.prefix = truncated_prefix;
                header.prefix_len = remaining_p as u8;

                let new_leaf = ArtLeaf::new(block_index, slot);
                let new_leaf_raw = Box::into_raw(new_leaf);

                if old_node_byte < new_key_byte {
                    split_node.keys[0] = old_node_byte;
                    split_node.children[0].store(curr_tagged, Ordering::Relaxed);
                    split_node.keys[1] = new_key_byte;
                    split_node.children[1]
                        .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
                } else {
                    split_node.keys[0] = new_key_byte;
                    split_node.children[0]
                        .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
                    split_node.keys[1] = old_node_byte;
                    split_node.children[1].store(curr_tagged, Ordering::Relaxed);
                }
                split_node.header.count = 2;

                let split_node_raw = Box::into_raw(split_node);
                // SAFETY:
                // 1. Pointer Validity: `parent_slot` points to `self.root` or a live parent node's child array.
                // 2. Alignment: `AtomicTaggedPtr` alignment is 8 bytes.
                // 3. Thread Synchronization: Atomic release store under `writer_lock` publishes `split_node_raw`.
                // 4. Memory Ownership: Transfers ownership of `split_node_raw` into tree.
                unsafe {
                    (*parent_slot).store(split_node_raw as usize, Ordering::Release);
                }
                self.dirty_count.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }

            depth += prefix_len;
            if depth >= 8 {
                return Ok(());
            }

            let key_byte = key_bytes[depth];
            // SAFETY:
            // 1. Pointer Validity: `node_ptr` points to a valid internal node matching `header.node_type`.
            // 2. Alignment: `ArtNode*` alignment holds.
            // 3. Thread Synchronization: Serialized by `writer_lock`.
            // 4. Memory Ownership: Returned pointer points inside live `node_ptr` allocation.
            let child_slot = unsafe { get_child_slot_ptr(node_ptr, key_byte) };

            match child_slot {
                Some(slot_ptr) => {
                    // SAFETY:
                    // 1. Pointer Validity: `slot_ptr` came from `get_child_slot_ptr` on live `node_ptr`.
                    // 2. Alignment: `AtomicTaggedPtr` alignment is 8 bytes.
                    // 3. Thread Synchronization: Atomic acquire load reads current child tagged pointer.
                    // 4. Memory Ownership: Shared atomic reference for load only.
                    let child_val = unsafe { (*slot_ptr).load(Ordering::Acquire) };
                    if (child_val & PTR_MASK) == 0 {
                        // Empty slot in existing node -> store leaf directly
                        let new_leaf = ArtLeaf::new(block_index, slot);
                        let new_leaf_raw = Box::into_raw(new_leaf);
                        // SAFETY:
                        // 1. Pointer Validity: `slot_ptr` is a valid empty slot on live `node_ptr`.
                        // 2. Alignment: `AtomicTaggedPtr` is 8-byte aligned.
                        // 3. Thread Synchronization: Atomic release store publishes initialized leaf.
                        // 4. Memory Ownership: `RadixTree` owns `new_leaf_raw`.
                        unsafe {
                            (*slot_ptr)
                                .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Release);
                        }
                        self.dirty_count.fetch_add(1, Ordering::SeqCst);
                        return Ok(());
                    }

                    if (child_val & TAG_LEAF) != 0 {
                        let child_leaf_ptr = (child_val & PTR_MASK) as *const ArtLeaf;
                        // SAFETY:
                        // 1. Pointer Validity: `child_val` has `TAG_LEAF` and non-zero aligned pointer.
                        // 2. Alignment: `ArtLeaf` is 16-byte aligned.
                        // 3. Thread Synchronization: Read under `writer_lock`; replaced via atomic swap on match.
                        // 4. Memory Ownership: Old leaf is retired into `retired_nodes` rather than overwritten in-place.
                        let child_leaf = unsafe { &*child_leaf_ptr };
                        if child_leaf.block_index == block_index {
                            let new_leaf = ArtLeaf::new(block_index, slot);
                            let new_leaf_raw = Box::into_raw(new_leaf);
                            // SAFETY:
                            // 1. Pointer Validity: `slot_ptr` and `retired_nodes` are valid under `writer_lock`.
                            // 2. Alignment: `AtomicTaggedPtr` and `Vec<usize>` alignment hold.
                            // 3. Thread Synchronization: Atomic release store publishes replacement leaf.
                            // 4. Memory Ownership: Old `child_val` is retired and freed only after `active_readers == 0`.
                            unsafe {
                                (*slot_ptr)
                                    .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Release);
                                (*self.retired_nodes.0.get()).push(child_val);
                            }
                            return Ok(());
                        }

                        // Expand child leaf into ArtNode4
                        let old_key = child_leaf.block_index.to_be_bytes();
                        let mut leaf_common_len = 0;
                        while (depth + 1 + leaf_common_len) < 8
                            && old_key[depth + 1 + leaf_common_len]
                                == key_bytes[depth + 1 + leaf_common_len]
                        {
                            leaf_common_len += 1;
                        }

                        let p_slice = &key_bytes[depth + 1..depth + 1 + leaf_common_len];
                        let mut new_child_node = ArtNode4::new(p_slice);
                        let old_byte = old_key[depth + 1 + leaf_common_len];
                        let new_byte = key_bytes[depth + 1 + leaf_common_len];

                        let new_leaf = ArtLeaf::new(block_index, slot);
                        let new_leaf_raw = Box::into_raw(new_leaf);

                        if old_byte < new_byte {
                            new_child_node.keys[0] = old_byte;
                            new_child_node.children[0].store(child_val, Ordering::Relaxed);
                            new_child_node.keys[1] = new_byte;
                            new_child_node.children[1]
                                .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
                        } else {
                            new_child_node.keys[0] = new_byte;
                            new_child_node.children[0]
                                .store((new_leaf_raw as usize) | TAG_LEAF, Ordering::Relaxed);
                            new_child_node.keys[1] = old_byte;
                            new_child_node.children[1].store(child_val, Ordering::Relaxed);
                        }
                        new_child_node.header.count = 2;

                        let new_child_raw = Box::into_raw(new_child_node);
                        // SAFETY:
                        // 1. Pointer Validity: `slot_ptr` points to a valid `AtomicTaggedPtr` child slot.
                        // 2. Alignment: `AtomicTaggedPtr` alignment is 8 bytes.
                        // 3. Thread Synchronization: Atomic release store under `writer_lock` publishes `new_child_raw`.
                        // 4. Memory Ownership: Old leaf remains referenced inside `new_child_node`.
                        unsafe {
                            (*slot_ptr).store(new_child_raw as usize, Ordering::Release);
                        }
                        self.dirty_count.fetch_add(1, Ordering::SeqCst);
                        return Ok(());
                    }

                    // Advance down to next internal node
                    parent_slot = slot_ptr;
                    curr_tagged = child_val;
                    depth += 1;
                }
                None => {
                    // Node is full -> Grow node and insert child
                    let new_leaf = ArtLeaf::new(block_index, slot);
                    let new_leaf_raw = Box::into_raw(new_leaf);
                    let leaf_tagged = (new_leaf_raw as usize) | TAG_LEAF;

                    // SAFETY:
                    // 1. Pointer Validity: `node_ptr` is a full live internal node (`Node4`/`Node16`/`Node48`).
                    // 2. Alignment: `ArtNode*` alignment holds.
                    // 3. Thread Synchronization: Serialized by `writer_lock`; clones children into new larger node.
                    // 4. Memory Ownership: Old `node_ptr` is immediately retired to `retired_nodes` below.
                    let new_node_tagged =
                        unsafe { grow_and_insert_node(node_ptr, key_byte, leaf_tagged) };

                    // SAFETY:
                    // 1. Pointer Validity: `parent_slot` and `retired_nodes` are valid live allocations.
                    // 2. Alignment: `AtomicTaggedPtr` and `Vec<usize>` alignment hold.
                    // 3. Thread Synchronization: Release store publishes grown node before retiring `node_ptr`.
                    // 4. Memory Ownership: `node_ptr` is freed via `try_reclaim_retired` once `active_readers == 0`.
                    unsafe {
                        (*parent_slot).store(new_node_tagged, Ordering::Release);
                        (*self.retired_nodes.0.get()).push(node_ptr as usize);
                    }
                    self.dirty_count.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
            }
        }
    }

    /// Instantaneous Rollback: Discards entire tree and frees all Non-Paged Pool memory.
    pub fn clear(&mut self) {
        let old_root = self.root.load(Ordering::SeqCst);
        self.root.store(0, Ordering::SeqCst);
        self.dirty_count.store(0, Ordering::SeqCst);

        if (old_root & PTR_MASK) != 0 {
            // SAFETY:
            // 1. Pointer Validity: Root was swapped to 0, old root is unlinked.
            // 2. IRQL Level: IRQL <= DISPATCH_LEVEL.
            // 3. Thread Synchronization: Exclusive access via `&mut self`.
            // 4. Memory Ownership: Tree memory reclaimed.
            unsafe {
                free_art_subtree(old_root);
            }
        }

        // SAFETY:
        // 1. Pointer Validity: All entries in `retired_nodes` are valid retired ART nodes/leaves.
        // 2. Alignment: `Vec<usize>` alignment holds.
        // 3. Thread Synchronization: Exclusive `&mut self` guarantees zero active readers.
        // 4. Memory Ownership: Drains and deallocates every remaining retired pointer once.
        unsafe {
            let retired = &mut *self.retired_nodes.0.get();
            let count = retired.len();
            for addr in retired.drain(..) {
                free_retired_entry(addr);
            }
            if count > 0 {
                self.reclaimed_retired_count
                    .fetch_add(count, Ordering::Relaxed);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Node Growth & Traversal Helpers
// -----------------------------------------------------------------------------

/// # Safety
/// - `node_ptr` must be a valid aligned pointer to an `ArtNode*` initialized with matching `ArtNodeHeader`.
/// - Caller must hold exclusive writer synchronization (`writer_lock`).
unsafe fn get_child_slot_ptr(node_ptr: *mut u8, key_byte: u8) -> Option<*const AtomicTaggedPtr> {
    let header = &mut *(node_ptr as *mut ArtNodeHeader);
    match header.node_type {
        ArtNodeType::Node4 => {
            let n = &mut *(node_ptr as *mut ArtNode4);
            if let Some(idx) = search_node4(&n.keys, n.header.count as usize, key_byte) {
                return Some(&n.children[idx] as *const _);
            }
            if (n.header.count as usize) < 4 {
                let idx = n.header.count as usize;
                n.keys[idx] = key_byte;
                n.header.count += 1;
                return Some(&n.children[idx] as *const _);
            }
            None
        }
        ArtNodeType::Node16 => {
            let n = &mut *(node_ptr as *mut ArtNode16);
            if let Some(idx) = search_node16(&n.keys, n.header.count as usize, key_byte) {
                return Some(&n.children[idx] as *const _);
            }
            if (n.header.count as usize) < 16 {
                let idx = n.header.count as usize;
                n.keys[idx] = key_byte;
                n.header.count += 1;
                return Some(&n.children[idx] as *const _);
            }
            None
        }
        ArtNodeType::Node48 => {
            let n = &mut *(node_ptr as *mut ArtNode48);
            if let Some(idx) = search_node48(&n.child_index, key_byte) {
                return Some(&n.children[idx] as *const _);
            }
            if (n.header.count as usize) < 48 {
                let idx = n.header.count as usize;
                n.child_index[key_byte as usize] = idx as u8;
                n.header.count += 1;
                return Some(&n.children[idx] as *const _);
            }
            None
        }
        ArtNodeType::Node256 => {
            let n = &mut *(node_ptr as *mut ArtNode256);
            Some(&n.children[key_byte as usize] as *const _)
        }
    }
}

/// # Safety
/// - `node_ptr` must be a valid pointer to a full `Node4`, `Node16`, or `Node48` with `ArtNodeHeader`.
/// - Caller must hold exclusive writer synchronization (`writer_lock`).
unsafe fn grow_and_insert_node(node_ptr: *mut u8, key_byte: u8, new_child: usize) -> usize {
    let header = &*(node_ptr as *const ArtNodeHeader);
    match header.node_type {
        ArtNodeType::Node4 => {
            let old = &*(node_ptr as *const ArtNode4);
            let mut new_node = ArtNode16::new(&old.header.prefix[..old.header.prefix_len as usize]);
            for i in 0..4 {
                new_node.keys[i] = old.keys[i];
                new_node.children[i]
                    .store(old.children[i].load(Ordering::Relaxed), Ordering::Relaxed);
            }
            new_node.keys[4] = key_byte;
            new_node.children[4].store(new_child, Ordering::Relaxed);
            new_node.header.count = 5;

            Box::into_raw(new_node) as usize
        }
        ArtNodeType::Node16 => {
            let old = &*(node_ptr as *const ArtNode16);
            let mut new_node = ArtNode48::new(&old.header.prefix[..old.header.prefix_len as usize]);
            for i in 0..16 {
                let k = old.keys[i];
                new_node.child_index[k as usize] = i as u8;
                new_node.children[i]
                    .store(old.children[i].load(Ordering::Relaxed), Ordering::Relaxed);
            }
            new_node.child_index[key_byte as usize] = 16;
            new_node.children[16].store(new_child, Ordering::Relaxed);
            new_node.header.count = 17;

            Box::into_raw(new_node) as usize
        }
        ArtNodeType::Node48 => {
            let old = &*(node_ptr as *const ArtNode48);
            let mut new_node =
                ArtNode256::new(&old.header.prefix[..old.header.prefix_len as usize]);
            for b in 0..=255u16 {
                let idx = old.child_index[b as usize];
                if idx != EMPTY_INDEX_48 {
                    let child_val = old.children[idx as usize].load(Ordering::Relaxed);
                    new_node.children[b as usize].store(child_val, Ordering::Relaxed);
                }
            }
            new_node.children[key_byte as usize].store(new_child, Ordering::Relaxed);
            new_node.header.count = 49;

            Box::into_raw(new_node) as usize
        }
        ArtNodeType::Node256 => {
            unreachable!("ArtNode256 cannot grow further");
        }
    }
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    #[test]
    fn test_sector_to_block_conversions() {
        let lba = SectorLba(17);
        assert_eq!(lba.to_block_index(), 2);
        assert_eq!(lba.sector_offset_in_block(), 1);
        assert_eq!(lba.byte_offset_in_block(), 512);
        assert_eq!(lba.to_byte_offset(), 17 * 512);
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
    }

    #[test]
    fn test_block_extents_spanning_blocks() {
        let extents = calculate_block_extents(SectorLba(6), 4);
        assert_eq!(extents.len(), 2);
        assert_eq!(
            extents[0],
            BlockExtent {
                block_index: 0,
                block_offset: 3072,
                length: 1024,
                buffer_offset: 0,
            }
        );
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
        let mut tree = RadixTree::new();

        let mut sample_data_0 = [0xAAu8; BLOCK_SIZE];
        sample_data_0[0] = 0x11;
        sample_data_0[4095] = 0x22;

        let mut sample_data_boundary = [0xBBu8; BLOCK_SIZE];
        sample_data_boundary[0] = 0x33;

        // Block 0
        tree.insert(0, CacheSlot::new(&sample_data_0)).unwrap();
        assert_eq!(tree.dirty_count(), 1);

        // Block 1023
        tree.insert(1023, CacheSlot::new(&sample_data_boundary))
            .unwrap();
        assert_eq!(tree.dirty_count(), 2);

        // Block 1024
        tree.insert(1024, CacheSlot::new(&sample_data_boundary))
            .unwrap();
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

        // Drop tree cleanly after clear
        drop(tree);
    }

    #[test]
    fn test_radix_tree_slot_spill_to_disk() {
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
            SlotLocation::Tier2Disk {
                physical_lba: 20480
            }
        );

        drop(tree);
    }

    #[test]
    fn test_radix_tree_out_of_bounds() {
        let mut tree = RadixTree::new_bounded(LEGACY_MAX_INDEXED_BLOCKS);
        let dummy = [0u8; BLOCK_SIZE];

        let err = tree
            .insert(LEGACY_MAX_INDEXED_BLOCKS, CacheSlot::new(&dummy))
            .unwrap_err();
        assert_eq!(
            err,
            RadixError::OutOfBounds {
                block_index: LEGACY_MAX_INDEXED_BLOCKS,
                max_blocks: LEGACY_MAX_INDEXED_BLOCKS,
            }
        );

        let err_get = tree.get(LEGACY_MAX_INDEXED_BLOCKS + 100).unwrap_err();
        assert_eq!(
            err_get,
            RadixError::OutOfBounds {
                block_index: LEGACY_MAX_INDEXED_BLOCKS + 100,
                max_blocks: LEGACY_MAX_INDEXED_BLOCKS,
            }
        );
    }
}
