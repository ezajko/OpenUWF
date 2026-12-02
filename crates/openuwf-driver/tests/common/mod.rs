//! Shared Test Fixtures for openuwf-driver Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use openuwf_driver::cache::CacheError;
use openuwf_driver::radix::{BLOCK_SIZE, SECTOR_SIZE};
use openuwf_protocol::ioctl::{
    OuwfOverlayConfigReq, OuwfSwapConfigReq, OuwfSwapExtentDescriptor, OUWF_PROTOCOL_MAGIC,
};

static ALLOC_TEST_MUTEX: Mutex<()> = Mutex::new(());

/// Serializes tests that assert process-wide `ALLOCATED_NONPAGED_BYTES` deltas.
pub fn alloc_guard() -> MutexGuard<'static, ()> {
    ALLOC_TEST_MUTEX
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

pub fn make_overlay_config(
    overlay_type: u32,
    tier1_bytes: u64,
    tier2_bytes: u64,
) -> OuwfOverlayConfigReq {
    OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type,
        tier1_max_bytes: tier1_bytes,
        tier2_max_bytes: tier2_bytes,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    }
}

pub fn make_swap_config(
    virtual_block_start: u64,
    physical_lba: u64,
    block_count: u64,
    total_swap_blocks: u64,
) -> OuwfSwapConfigReq {
    let mut cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: total_swap_blocks * BLOCK_SIZE as u64,
        ..Default::default()
    };
    cfg.extents[0] = OuwfSwapExtentDescriptor {
        virtual_block_start,
        physical_lba,
        block_count,
    };
    cfg
}

/// Exposes an aligned stack `#[repr(C)]` request/superblock struct as a byte slice for IOCTL tests.
pub fn struct_as_bytes<T: Copy>(value: &T) -> &[u8] {
    // SAFETY:
    // 1. Pointer Validity: `value` is a shared reference to a valid initialized `T`.
    // 2. Alignment: `[u8]` requires 1-byte alignment.
    // 3. Thread Synchronization: Borrowed immutably for the lifetime of `&T`.
    // 4. Memory Ownership: Slice lifetime is tied strictly to `&value`.
    unsafe {
        core::slice::from_raw_parts(value as *const T as *const u8, core::mem::size_of::<T>())
    }
}

/// Simulated physical volume + Tier 2 swap storage backing driver dispatch tests.
pub struct MockStorage {
    pub sectors: RefCell<HashMap<u64, [u8; SECTOR_SIZE]>>,
    pub swap_blocks: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>>,
    pub default_fill: u8,
}

impl MockStorage {
    pub fn with_fill(default_fill: u8) -> Self {
        Self {
            sectors: RefCell::new(HashMap::new()),
            swap_blocks: RefCell::new(HashMap::new()),
            default_fill,
        }
    }

    pub fn write_sector(&self, lba: u64, data: &[u8; SECTOR_SIZE]) {
        self.sectors.borrow_mut().insert(lba, *data);
    }

    pub fn read_4k_block(
        &self,
        block_index: u64,
        out_buffer: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        let base_sector = block_index * 8;
        let sectors = self.sectors.borrow();
        for i in 0..8 {
            let lba = base_sector + i;
            let offset = (i as usize) * SECTOR_SIZE;
            if let Some(sector_data) = sectors.get(&lba) {
                out_buffer[offset..offset + SECTOR_SIZE].copy_from_slice(sector_data);
            } else {
                out_buffer[offset..offset + SECTOR_SIZE].fill(self.default_fill);
            }
        }
        Ok(())
    }

    pub fn write_swap_block(
        &self,
        physical_lba: u64,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        self.swap_blocks.borrow_mut().insert(physical_lba, *data);
        Ok(())
    }

    pub fn read_swap_block(
        &self,
        physical_lba: u64,
        out_buffer: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        let swap = self.swap_blocks.borrow();
        if let Some(data) = swap.get(&physical_lba) {
            out_buffer.copy_from_slice(data);
            Ok(())
        } else {
            Err(CacheError::DiskIoFailed)
        }
    }
}
