//! openuwf-driver: Ring 0 WDM/KMDF Volume Upper Filter Driver for OpenUWF
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Architecture:
//! - Ephemeral 2-Level Radix Translation Engine (4 KB block granularity)
//! - Non-Paged Pool Lookaside RAM Cache (CoW redirection)
//! - WDM Volume Upper Filter FiDO above partmgr.sys and CDO \Device\OpenUWFControl

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod cache;
pub mod device;
pub mod dispatch;
pub mod entry;
pub mod radix;

pub use cache::{CacheError, CacheLookup, OverlayCache, SwapExtentTable};
pub use device::{ControlDeviceExtension, ProtectionState, VolumeFilterExtension};
pub use dispatch::{
    dispatch_control_device, dispatch_volume_filter, DispatchAction, IrpMajorFunction,
};
pub use radix::{
    calculate_block_extents, BlockExtent, CacheSlot, RadixError, RadixTree, SectorLba,
    SlotLocation, BLOCK_SIZE, MAX_INDEXED_BLOCKS, SECTOR_SIZE, SECTORS_PER_BLOCK,
};

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
struct DummyAlloc;

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
unsafe impl core::alloc::GlobalAlloc for DummyAlloc {
    unsafe fn alloc(&self, _layout: core::alloc::Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[cfg(all(not(feature = "std"), not(test), not(target_os = "windows")))]
#[global_allocator]
static GLOBAL: DummyAlloc = DummyAlloc;

