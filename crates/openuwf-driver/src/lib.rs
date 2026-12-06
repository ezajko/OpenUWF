//! openuwf-driver: Ring 0 Hybrid Volume Upper Filter + FltMgr Minifilter (ADR-013 / Revised ADR-009)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Architecture:
//! - Sharded EX_SPIN_LOCK + LOOKASIDE_LIST_EX 64-bit LBA Overlay Index (4 KB granularity)
//! - Hybrid Tier 1 RAM Lookaside + Tier 2 Disk Swap Spillover
//! - FltMgr Filesystem Minifilter Exclusion & Live Commit Engine above ntfs.sys
//! - WDM Volume Upper Filter FiDO (preserving volsnap/fvevol) and CDO \Device\OpenUWFControl

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod cache;
pub mod device;
pub mod dispatch;
pub mod entry;
pub mod minifilter;
pub mod radix;
pub mod sharded_map;

pub use cache::{
    CacheError, CacheLookup, OverlayCache, OverlayThresholdState, SwapExtentTable,
    AB_SUPERBLOCK_RESERVED_BLOCKS, DEFAULT_SUPERBLOCK_RESERVED_BLOCKS,
};
pub use device::{
    decode_superblock_block, encode_next_ab_superblock, select_active_ab_superblock,
    AbSuperblockSelection, ControlDeviceExtension, ProtectionState, SuperblockSlot,
    VolumeFilterExtension,
};
pub use dispatch::{
    dispatch_control_device, dispatch_volume_device_control, dispatch_volume_filter,
    dispatch_volume_filter_with_ioctl, dispatch_volume_power, dispatch_volume_read,
    dispatch_volume_trim, DeviceDataSetRange, DeviceManageDataSetAttributes, DispatchAction,
    IrpMajorFunction, DEVICE_DSM_ACTION_TRIM, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
};
pub use minifilter::{MinifilterDecision, MinifilterExclusionTable};
#[allow(deprecated)]
pub use radix::RadixTree;
pub use radix::{
    calculate_block_extents, BlockExtent, CacheSlot, RadixError, SectorLba, SlotLocation,
    BLOCK_SIZE, MAX_EXTENT_SECTORS, MAX_INDEXED_BLOCKS, SECTORS_PER_BLOCK, SECTOR_SIZE,
};
pub use sharded_map::{KernelExSpinLock, OverlayPoolMetrics, ShardedOverlayMap};

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
struct DummyAlloc;

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
// SAFETY:
// 1. Pointer Validity: Dummy non-Windows `#![no_std]` stub returns null (`alloc` failure).
// 2. Alignment: N/A (null pointer returned).
// 3. Thread Synchronization: Stateless zero-sized type.
// 4. Memory Ownership: Windows kernel targets use `ExAllocatePool2` / `LOOKASIDE_LIST_EX`.
unsafe impl core::alloc::GlobalAlloc for DummyAlloc {
    unsafe fn alloc(&self, _layout: core::alloc::Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
#[global_allocator]
static GLOBAL: DummyAlloc = DummyAlloc;
