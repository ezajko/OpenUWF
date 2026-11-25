//! Integration test suite for openuwf-driver RAM Lookaside Overlay
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::cache::CacheError;
use openuwf_driver::dispatch::{
    dispatch_volume_filter, DispatchAction, IrpMajorFunction, STATUS_DISK_FULL, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, ALLOCATED_NONPAGED_BYTES, BLOCK_SIZE, SECTOR_SIZE};
use openuwf_driver::{ControlDeviceExtension, VolumeFilterExtension};
use openuwf_protocol::ioctl::*;
use std::collections::HashMap;
use std::sync::atomic::Ordering;

/// Mock Physical Storage Layer backing the filter driver.
struct MockPhysicalDisk {
    sectors: HashMap<u64, [u8; SECTOR_SIZE]>,
}

impl MockPhysicalDisk {
    fn new() -> Self {
        Self {
            sectors: HashMap::new(),
        }
    }

    fn read_4k_block(
        &self,
        block_index: u64,
        out_buffer: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        let base_sector = block_index * 8;
        for i in 0..8 {
            let sector_lba = base_sector + i;
            let offset = (i as usize) * SECTOR_SIZE;
            if let Some(sector_data) = self.sectors.get(&sector_lba) {
                out_buffer[offset..offset + SECTOR_SIZE].copy_from_slice(sector_data);
            } else {
                out_buffer[offset..offset + SECTOR_SIZE].fill(0x00);
            }
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_SIZE]) {
        self.sectors.insert(lba, *data);
    }
}

#[test]
fn test_end_to_end_ram_overlay_lifecycle_and_instant_rollback() {
    let initial_allocated = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);

    // 1. Initialize mock physical disk with pristine data on partition D: (volume index 3)
    let mut disk = MockPhysicalDisk::new();
    let pristine_sector = [0x5A; SECTOR_SIZE];
    for lba in 0..64 {
        disk.write_sector(lba, &pristine_sector);
    }

    // 2. Setup Driver CDO and FiDO
    let mut cdo = ControlDeviceExtension::new();
    let mut fido = VolumeFilterExtension::new(3, core::ptr::null_mut());
    fido.overlay_cache.configure(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 1,                   // RAM-only
        tier1_max_bytes: 64 * 1024 * 1024, // 64 MB
        tier2_max_bytes: 0,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });

    // 3. Perform writes through the filter driver (modifying sectors 8..24 = blocks 1..3)
    let mut write_payload = vec![0xCCu8; 16 * SECTOR_SIZE]; // 8 KB = 2 blocks
    let write_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        16,
        &mut write_payload,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );

    assert_eq!(
        write_action,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 16 * SECTOR_SIZE,
        }
    );
    assert_eq!(fido.redirected_write_ops, 1);
    assert_eq!(fido.overlay_cache.used_bytes(), 2 * BLOCK_SIZE as u64);

    // 4. Verify Read from dirty blocks hits RAM overlay
    let mut read_buf = [0u8; BLOCK_SIZE];
    let read_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(8), // block 1
        8,
        &mut read_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );

    assert_eq!(
        read_action,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf, [0xCCu8; BLOCK_SIZE]);

    // 5. Verify Read from clean blocks falls back to physical disk (pass-through)
    let mut clean_read_buf = [0u8; BLOCK_SIZE];
    let clean_read_action = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(0), // block 0 (unmodified)
        8,
        &mut clean_read_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );

    assert_eq!(clean_read_action, DispatchAction::PassThrough);

    // 6. Query Telemetry via CDO
    cdo.register_volume(fido);
    let status = cdo.get_status();
    assert_eq!(status.is_active, 1);
    assert_eq!(status.protected_volume_mask, 1 << 3);
    assert_eq!(status.redirected_write_ops, 1);

    let stats = cdo.get_overlay_stats();
    assert_eq!(stats.tier1_ram_used_bytes, 2 * BLOCK_SIZE as u64);
    assert_eq!(stats.dirty_radix_nodes, 2);

    // 7. Instant Rollback (Reboot-to-Restore simulation)
    cdo.volumes[0].rollback();
    assert_eq!(cdo.volumes[0].overlay_cache.used_bytes(), 0);

    let mut post_rollback_buf = [0u8; BLOCK_SIZE];
    let post_rollback_read = dispatch_volume_filter(
        &mut cdo.volumes[0],
        IrpMajorFunction::Read,
        SectorLba(8), // block 1
        8,
        &mut post_rollback_buf,
        |idx, buf| disk.read_4k_block(idx, buf),
        |_lba, _buf| Ok(()),
        |_lba, _buf| Ok(()),
    );

    // With overlay discarded, read passes through to pristine disk
    assert_eq!(post_rollback_read, DispatchAction::PassThrough);

    // 8. Clean up and verify memory leak invariant
    drop(cdo);
    let final_allocated = ALLOCATED_NONPAGED_BYTES.load(Ordering::SeqCst);
    assert_eq!(
        initial_allocated, final_allocated,
        "All non-paged pool memory must be reclaimed on unload"
    );
}

#[test]
fn test_ram_overlay_saturation_defense() {
    let mut fido = VolumeFilterExtension::new(1, core::ptr::null_mut());
    // Limit overlay to 8 KB (2 blocks)
    fido.overlay_cache.configure(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 1,
        tier1_max_bytes: (2 * BLOCK_SIZE) as u64,
        tier2_max_bytes: 0,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });

    let mut buf = [0x77u8; BLOCK_SIZE];

    // Write 1st block -> Ok
    let a1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(0),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );

    // Write 2nd block -> Ok
    let a2 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a2,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );

    // Write 3rd block -> Exceeds 8 KB ceiling -> STATUS_DISK_FULL
    let a3 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(16),
        8,
        &mut buf,
        |_idx, _b| Ok(()),
        |_lba, _b| Ok(()),
        |_lba, _b| Ok(()),
    );
    assert_eq!(
        a3,
        DispatchAction::Complete {
            status: STATUS_DISK_FULL,
            information: 0,
        }
    );
    assert_eq!(fido.overlay_cache.stats(1).overflow_drop_count, 1);
}
