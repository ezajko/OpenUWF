//! Milestone 3 Integration Test: Hybrid Overlay & Boot Immutability
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Validates:
//! 1. Tier 1 RAM to Tier 2 Disk Swap spillover bypassing filesystem via physical LBAs.
//! 2. Persistent Boot Superblock state transitions & Thaw-for-N-Reboots countdown.
//! 3. Fast Startup and Hibernation suppression (STATUS_NOT_SUPPORTED).
//! 4. IOCTL ABI contracts for swap configuration and superblock synchronization.

use openuwf_driver::cache::CacheError;
use openuwf_driver::dispatch::{
    dispatch_control_device, dispatch_volume_filter, DispatchAction, IrpMajorFunction,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};
use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTOR_SIZE};
use openuwf_driver::{ControlDeviceExtension, ProtectionState, VolumeFilterExtension};
use openuwf_protocol::ioctl::*;
use std::cell::RefCell;
use std::collections::HashMap;

/// Simulated Storage Hardware supporting underlying volume and dedicated swap extents.
struct SimulatedHardware {
    physical_volume: RefCell<HashMap<u64, [u8; SECTOR_SIZE]>>,
    swap_storage: RefCell<HashMap<u64, [u8; BLOCK_SIZE]>>,
}

impl SimulatedHardware {
    fn new() -> Self {
        Self {
            physical_volume: RefCell::new(HashMap::new()),
            swap_storage: RefCell::new(HashMap::new()),
        }
    }

    fn read_volume_block(
        &self,
        block_index: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        let base_sector = block_index * 8;
        let volume = self.physical_volume.borrow();
        for i in 0..8 {
            let lba = base_sector + i;
            let offset = (i as usize) * SECTOR_SIZE;
            if let Some(sector) = volume.get(&lba) {
                out[offset..offset + SECTOR_SIZE].copy_from_slice(sector);
            } else {
                out[offset..offset + SECTOR_SIZE].fill(0xAA); // Pristine unwritten disk pattern
            }
        }
        Ok(())
    }

    fn write_swap_block(
        &self,
        physical_lba: u64,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        self.swap_storage.borrow_mut().insert(physical_lba, *data);
        Ok(())
    }

    fn read_swap_block(
        &self,
        physical_lba: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), CacheError> {
        let swap = self.swap_storage.borrow();
        if let Some(data) = swap.get(&physical_lba) {
            out.copy_from_slice(data);
            Ok(())
        } else {
            Err(CacheError::DiskIoFailed)
        }
    }
}

#[test]
fn test_hybrid_overlay_spillover_and_hibernation_suppression() {
    let hw = SimulatedHardware::new();
    let mut fido = VolumeFilterExtension::new(2, core::ptr::null_mut()); // Partition C:

    // 1. Configure hybrid overlay: 4 KB Tier 1 RAM, 64 KB Tier 2 Disk Swap
    fido.overlay_cache.configure(&OuwfOverlayConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        overlay_type: 2, // Hybrid
        tier1_max_bytes: 4096,
        tier2_max_bytes: 65536,
        warning_threshold_pct: 80,
        critical_reboot_pct: 92,
    });

    let swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: 65536,
        extents: [
            OuwfSwapExtentDescriptor {
                virtual_block_start: 0,
                physical_lba: 500_000,
                block_count: 16,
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
    fido.configure_swap(&swap_cfg);

    // 2. Write Block 0 (sectors 0..8) -> Absorb into Tier 1 RAM
    let mut payload_0 = [0x11u8; BLOCK_SIZE];
    let action_0 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(0),
        8,
        &mut payload_0,
        |idx, buf| hw.read_volume_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        action_0,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(fido.overlay_cache.tier1_used_bytes(), 4096);
    assert_eq!(fido.overlay_cache.tier2_used_bytes(), 0);

    // 3. Write Block 1 (sectors 8..16) -> Saturated RAM spills to Tier 2 Disk Swap (LBA 500,008)
    let mut payload_1 = [0x22u8; BLOCK_SIZE];
    let action_1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Write,
        SectorLba(8),
        8,
        &mut payload_1,
        |idx, buf| hw.read_volume_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        action_1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(fido.overlay_cache.tier1_used_bytes(), 4096);
    assert_eq!(fido.overlay_cache.tier2_used_bytes(), 4096);
    assert!(hw.swap_storage.borrow().contains_key(&500_008));
    assert_eq!(hw.swap_storage.borrow().get(&500_008).unwrap(), &payload_1);

    // 4. Read Verification: Block 0 hits RAM, Block 1 hits Disk, Block 2 is unmodified clean pass-through
    let mut read_buf_0 = [0u8; BLOCK_SIZE];
    let r_act_0 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(0),
        8,
        &mut read_buf_0,
        |idx, buf| hw.read_volume_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        r_act_0,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf_0, payload_0);

    let mut read_buf_1 = [0u8; BLOCK_SIZE];
    let r_act_1 = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(8),
        8,
        &mut read_buf_1,
        |idx, buf| hw.read_volume_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(
        r_act_1,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: BLOCK_SIZE,
        }
    );
    assert_eq!(read_buf_1, payload_1);

    let mut read_buf_clean = [0u8; BLOCK_SIZE];
    let r_act_clean = dispatch_volume_filter(
        &mut fido,
        IrpMajorFunction::Read,
        SectorLba(16),
        8,
        &mut read_buf_clean,
        |idx, buf| hw.read_volume_block(idx, buf),
        |lba, buf| hw.write_swap_block(lba, buf),
        |lba, buf| hw.read_swap_block(lba, buf),
    );
    assert_eq!(r_act_clean, DispatchAction::PassThrough);

    // 5. Intercept Power IRP: Hibernation must be rejected to suppress Fast Startup leakage,
    // while non-hibernate power states pass through cleanly.
    let power_act = openuwf_driver::dispatch_volume_power(
        &fido,
        openuwf_driver::dispatch::IRP_MN_SET_POWER,
        openuwf_driver::dispatch::POWER_SYSTEM_HIBERNATE,
    );
    assert_eq!(
        power_act,
        DispatchAction::Complete {
            status: STATUS_NOT_SUPPORTED,
            information: 0,
        }
    );
    assert_eq!(
        openuwf_driver::dispatch_volume_power(&fido, openuwf_driver::dispatch::IRP_MN_SET_POWER, 3,),
        DispatchAction::PassThrough
    );

    // 6. Instant Rollback restores 100% pristine disk state
    fido.rollback();
    assert_eq!(fido.overlay_cache.used_bytes(), 0);
}

#[test]
fn test_boot_superblock_countdown_across_reboots() {
    let mut fido = VolumeFilterExtension::new(2, core::ptr::null_mut());

    // Initialize Superblock configured for Thaw-for-2-Reboots
    let mut sb = OuwfBootSuperblock::default();
    sb.is_active = 0;
    sb.thaw_reboots_remaining = 2;
    sb.update_checksum();

    fido.load_superblock(sb);
    assert_eq!(fido.state, ProtectionState::Thawed);

    // Reboot 1: Decrements to 1, remains Thawed
    let armed_1 = fido.transition_boot();
    assert!(!armed_1);
    assert_eq!(fido.state, ProtectionState::Thawed);
    assert_eq!(fido.thaw_reboots_remaining, 1);

    // Reboot 2: Decrements to 0, automatically re-arms protection to Frozen!
    let armed_2 = fido.transition_boot();
    assert!(armed_2);
    assert_eq!(fido.state, ProtectionState::Frozen);
    assert_eq!(fido.thaw_reboots_remaining, 0);

    // Reboot 3: Stays Frozen
    let armed_3 = fido.transition_boot();
    assert!(armed_3);
    assert_eq!(fido.state, ProtectionState::Frozen);
}

#[test]
fn test_control_device_swap_and_superblock_ioctls() {
    let mut cdo = ControlDeviceExtension::new();
    let vol = VolumeFilterExtension::new(2, core::ptr::null_mut());
    cdo.register_volume(vol);

    // 1. IOCTL_OUWF_SET_SWAP_EXTENTS
    let swap_cfg = OuwfSwapConfigReq {
        magic: OUWF_PROTOCOL_MAGIC,
        extent_count: 1,
        total_swap_bytes: 1024 * 1024 * 1024,
        extents: [
            OuwfSwapExtentDescriptor {
                virtual_block_start: 0,
                physical_lba: 1_000_000,
                block_count: 262_144,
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
    // SAFETY:
    // 1. Pointer Validity: `swap_cfg` is a valid stack value of size `size_of::<OuwfSwapConfigReq>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Single-threaded test local borrow.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `swap_cfg`.
    let in_bytes = unsafe {
        core::slice::from_raw_parts(
            &swap_cfg as *const OuwfSwapConfigReq as *const u8,
            core::mem::size_of::<OuwfSwapConfigReq>(),
        )
    };
    let mut out_reply = [0u8; 16];

    let action = dispatch_control_device(
        &mut cdo,
        IrpMajorFunction::DeviceControl,
        Some(IOCTL_OUWF_SET_SWAP_EXTENTS),
        Some(in_bytes),
        Some(&mut out_reply),
    );
    match action {
        DispatchAction::Complete { status, .. } => assert_eq!(status, STATUS_SUCCESS),
        _ => panic!("expected Complete"),
    }

    // 2. IOCTL_OUWF_WRITE_SUPERBLOCK
    let mut sb = OuwfBootSuperblock::default();
    sb.thaw_reboots_remaining = 3;
    sb.is_active = 0;
    sb.update_checksum();

    // SAFETY:
    // 1. Pointer Validity: `sb` is a valid stack value of size `size_of::<OuwfBootSuperblock>()`.
    // 2. Alignment: Byte slice (`u8`) requires 1-byte alignment.
    // 3. Thread Synchronization: Single-threaded test local borrow.
    // 4. Memory Ownership: Slice lifetime is bounded strictly by `sb`.
    let sb_bytes = unsafe {
        core::slice::from_raw_parts(
            &sb as *const OuwfBootSuperblock as *const u8,
            core::mem::size_of::<OuwfBootSuperblock>(),
        )
    };
    let action_write_sb = dispatch_control_device(
        &mut cdo,
        IrpMajorFunction::DeviceControl,
        Some(IOCTL_OUWF_WRITE_SUPERBLOCK),
        Some(sb_bytes),
        Some(&mut out_reply),
    );
    match action_write_sb {
        DispatchAction::Complete { status, .. } => assert_eq!(status, STATUS_SUCCESS),
        _ => panic!("expected Complete"),
    }

    // 3. IOCTL_OUWF_READ_SUPERBLOCK
    let mut sb_read_buf = [0u8; 512];
    let action_read_sb = dispatch_control_device(
        &mut cdo,
        IrpMajorFunction::DeviceControl,
        Some(IOCTL_OUWF_READ_SUPERBLOCK),
        None,
        Some(&mut sb_read_buf),
    );
    match action_read_sb {
        DispatchAction::Complete {
            status,
            information,
        } => {
            assert_eq!(status, STATUS_SUCCESS);
            assert_eq!(information, 512);
            // SAFETY:
            // 1. Pointer Validity: `sb_read_buf` is 512 bytes >= `size_of::<OuwfBootSuperblock>()`.
            // 2. Alignment: `read_unaligned` avoids alignment UB on 1-byte aligned `[u8; 512]`.
            // 3. Thread Synchronization: Exclusive local stack buffer.
            // 4. Memory Ownership: Copies initialized bytes by value.
            let read_sb = unsafe {
                core::ptr::read_unaligned(sb_read_buf.as_ptr() as *const OuwfBootSuperblock)
            };
            assert_eq!(read_sb.magic, OUWF_SUPERBLOCK_MAGIC);
            assert_eq!(read_sb.thaw_reboots_remaining, 3);
            assert!(read_sb.is_valid());
        }
        _ => panic!("expected Complete"),
    }
}

#[test]
fn test_power_irp_only_blocks_hibernate_when_frozen() {
    use openuwf_driver::device::ProtectionState;
    use openuwf_driver::dispatch::{
        should_suppress_power_irp, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE,
    };

    // Frozen + SetPower + Hibernate => suppress
    assert!(should_suppress_power_irp(
        ProtectionState::Frozen,
        IRP_MN_SET_POWER,
        POWER_SYSTEM_HIBERNATE
    ));
    // Frozen + SetPower + S3 Sleep (3) => allow
    assert!(!should_suppress_power_irp(
        ProtectionState::Frozen,
        IRP_MN_SET_POWER,
        3
    ));
    // Frozen + QueryPower (0x03) + Hibernate => allow
    assert!(!should_suppress_power_irp(
        ProtectionState::Frozen,
        0x03,
        POWER_SYSTEM_HIBERNATE
    ));
    // Thawed + SetPower + Hibernate => allow
    assert!(!should_suppress_power_irp(
        ProtectionState::Thawed,
        IRP_MN_SET_POWER,
        POWER_SYSTEM_HIBERNATE
    ));
}
