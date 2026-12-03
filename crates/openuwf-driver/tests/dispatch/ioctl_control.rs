//! Control Device IOCTL, DSM TRIM Routing & DEVICE_OBJECT ABI Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashMap;

use openuwf_driver::cache::CacheError;
use openuwf_driver::device::{ControlDeviceExtension, VolumeFilterExtension};
use openuwf_driver::dispatch::{
    dispatch_control_device, dispatch_volume_device_control, dispatch_volume_filter,
    dispatch_volume_filter_with_ioctl, DeviceDataSetRange, DeviceManageDataSetAttributes,
    DispatchAction, IrpMajorFunction, DEVICE_DSM_ACTION_TRIM,
    IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER,
    STATUS_IO_DEVICE_ERROR, STATUS_SUCCESS,
};
use openuwf_driver::entry::DEVICE_OBJECT;
use openuwf_driver::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
use openuwf_protocol::ioctl::{
    OuwfBasicReply, OuwfBootSuperblock, OuwfExtentReq, OuwfSetStateReq,
    IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT, IOCTL_OUWF_COMMIT_EXTENTS, IOCTL_OUWF_READ_SUPERBLOCK,
    IOCTL_OUWF_SET_NEXT_STATE, IOCTL_OUWF_SET_SWAP_EXTENTS, IOCTL_OUWF_WRITE_SUPERBLOCK,
    OUWF_PROTOCOL_MAGIC, OUWF_SUPERBLOCK_MAGIC,
};

use crate::common::{make_overlay_config, make_swap_config, struct_as_bytes};

#[test]
fn test_control_device_swap_and_superblock_ioctls() {
    let mut cdo = ControlDeviceExtension::new();
    let vol = VolumeFilterExtension::new(2, core::ptr::null_mut());
    cdo.register_volume(vol);

    let swap_cfg = make_swap_config(0, 1_000_000, 262_144, 262_144);
    let in_bytes = struct_as_bytes(&swap_cfg);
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

    let mut sb = OuwfBootSuperblock {
        thaw_reboots_remaining: 3,
        is_active: 0,
        ..Default::default()
    };
    sb.update_checksum();

    let sb_bytes = struct_as_bytes(&sb);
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
fn test_cdo_unaligned_ioctl_input_and_none_output() {
    let mut cdo = ControlDeviceExtension::new();
    let req = OuwfSetStateReq {
        magic: OUWF_PROTOCOL_MAGIC,
        enable_protection: 1,
        immediate: 1,
        thaw_reboots_count: 0,
    };
    let raw = struct_as_bytes(&req);
    let mut unaligned = vec![0xAAu8];
    unaligned.extend_from_slice(raw);
    let act = dispatch_control_device(
        &mut cdo,
        IrpMajorFunction::DeviceControl,
        Some(IOCTL_OUWF_SET_NEXT_STATE),
        Some(&unaligned[1..]),
        None,
    );
    assert!(matches!(
        act,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    ));
}

#[test]
fn test_ioctl_add_passthrough_extent_validation_and_bypass() {
    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));

    let mut out = [0u8; core::mem::size_of::<OuwfBasicReply>()];
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(&[0u8; 8]),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0
        }
    );

    let invalid_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 100,
        sector_count: 0,
        flags: 0,
        _padding: 0,
    };
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(struct_as_bytes(&invalid_req)),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: out.len()
        }
    );

    let valid_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 80,
        sector_count: 16,
        flags: 1,
        _padding: 0,
    };
    let valid_bytes = struct_as_bytes(&valid_req);
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(valid_bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT),
            Some(valid_bytes),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    assert_eq!(cdo.volumes[0].passthrough_extents.len(), 1);

    let vol = &mut cdo.volumes[0];
    let mut write_buf = vec![0xA5u8; SECTOR_SIZE * 8];
    let act_pt_write = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Write,
        SectorLba(80),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(act_pt_write, DispatchAction::PassThrough);
    assert_eq!(vol.redirected_write_ops, 0);

    let act_pt_read = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Read,
        SectorLba(80),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(act_pt_read, DispatchAction::PassThrough);

    let act_cow = dispatch_volume_filter(
        vol,
        IrpMajorFunction::Write,
        SectorLba(160),
        8,
        &mut write_buf,
        |_, _| Ok(()),
        |_, _| Ok::<(), CacheError>(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        act_cow,
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: SECTOR_SIZE * 8
        }
    );
    assert_eq!(vol.redirected_write_ops, 1);
}

#[test]
fn test_ioctl_commit_extents_flushes_tier1_and_tier2_and_preserves_on_io_error() {
    let mut cdo = ControlDeviceExtension::new();
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.configure_overlay(&make_overlay_config(
        2,
        BLOCK_SIZE as u64,
        (BLOCK_SIZE * 4) as u64,
    ));
    vol.configure_swap(&make_swap_config(1, 5000, 3, 4));

    let mut swap_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    vol.overlay_cache
        .write_block(1, &[0x11u8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    vol.overlay_cache
        .write_block(2, &[0x22u8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    vol.overlay_cache
        .write_block(10, &[0xAAu8; BLOCK_SIZE], |lba, buf| {
            swap_disk.insert(lba, *buf);
            Ok(())
        })
        .unwrap();
    cdo.register_volume(vol);

    let commit_req = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: SECTORS_PER_BLOCK,
        sector_count: SECTORS_PER_BLOCK * 2,
        flags: 0,
        _padding: 0,
    };
    let err_reply = cdo.handle_commit_extents_with(
        &commit_req,
        |_, _| Err(CacheError::DiskIoFailed),
        |lba, buf| {
            *buf = *swap_disk.get(&lba).unwrap();
            Ok(())
        },
    );
    assert_eq!(err_reply.status_code, STATUS_IO_DEVICE_ERROR);
    assert_eq!(cdo.volumes[0].overlay_cache.stats(2).dirty_radix_nodes, 3);

    let mut base_disk: HashMap<u64, [u8; BLOCK_SIZE]> = HashMap::new();
    let ok_reply = cdo.handle_commit_extents_with(
        &commit_req,
        |block_idx, buf| {
            base_disk.insert(block_idx, *buf);
            Ok(())
        },
        |lba, buf| {
            *buf = *swap_disk.get(&lba).unwrap();
            Ok(())
        },
    );
    assert_eq!(ok_reply.status_code, STATUS_SUCCESS);
    assert_eq!(ok_reply.message_id, 2);
    assert_eq!(base_disk.get(&1).unwrap()[0], 0x11);
    assert_eq!(base_disk.get(&2).unwrap()[0], 0x22);
    assert!(!base_disk.contains_key(&10));
    let stats = cdo.volumes[0].overlay_cache.stats(2);
    assert_eq!(stats.dirty_radix_nodes, 1);
    assert_eq!(stats.tier1_ram_used_bytes, 0);
    assert_eq!(stats.tier2_disk_used_bytes, BLOCK_SIZE as u64);

    let commit_10 = OuwfExtentReq {
        magic: OUWF_PROTOCOL_MAGIC,
        volume_index: 0,
        starting_lba: 10 * SECTORS_PER_BLOCK,
        sector_count: SECTORS_PER_BLOCK,
        flags: 0,
        _padding: 0,
    };
    let mut out = [0u8; core::mem::size_of::<OuwfBasicReply>()];
    assert_eq!(
        dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_COMMIT_EXTENTS),
            Some(struct_as_bytes(&commit_10)),
            Some(&mut out),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: out.len()
        }
    );
    assert_eq!(cdo.volumes[0].overlay_cache.stats(2).dirty_radix_nodes, 0);
    assert_eq!(cdo.volumes[0].overlay_cache.used_bytes(), 0);
}

#[test]
fn test_volume_device_control_dsm_trim_routing_and_validation() {
    let mut vol = VolumeFilterExtension::new(0, core::ptr::null_mut());
    vol.overlay_cache
        .write_block(1, &[0x11; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();
    vol.overlay_cache
        .write_block(3, &[0x33; BLOCK_SIZE], |_, _| Ok(()))
        .unwrap();

    assert_eq!(
        dispatch_volume_device_control(&mut vol, 0x002D_0000, Some(&[])),
        DispatchAction::PassThrough
    );

    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&[0u8; 8])
        ),
        DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0
        }
    );

    let non_trim = DeviceManageDataSetAttributes {
        size: core::mem::size_of::<DeviceManageDataSetAttributes>() as u32,
        action: 0,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 28,
        data_set_ranges_length: 16,
    };
    let mut non_trim_buf = vec![0u8; 44];
    non_trim_buf[..28].copy_from_slice(struct_as_bytes(&non_trim));
    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&non_trim_buf)
        ),
        DispatchAction::PassThrough
    );

    let bad_dsm = DeviceManageDataSetAttributes {
        size: 28,
        action: DEVICE_DSM_ACTION_TRIM,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 128,
        data_set_ranges_length: 16,
    };
    let mut bad_buf = vec![0u8; 44];
    bad_buf[..28].copy_from_slice(struct_as_bytes(&bad_dsm));
    assert_eq!(
        dispatch_volume_device_control(
            &mut vol,
            IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
            Some(&bad_buf)
        ),
        DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0
        }
    );

    let hdr = DeviceManageDataSetAttributes {
        size: 28,
        action: DEVICE_DSM_ACTION_TRIM,
        flags: 0,
        parameter_block_offset: 0,
        parameter_block_length: 0,
        data_set_ranges_offset: 28,
        data_set_ranges_length: 16,
    };
    let range = DeviceDataSetRange {
        starting_offset: BLOCK_SIZE as i64,
        length_in_bytes: BLOCK_SIZE as u64,
    };
    let mut trim_buf = vec![0u8; 44];
    trim_buf[..28].copy_from_slice(struct_as_bytes(&hdr));
    trim_buf[28..44].copy_from_slice(struct_as_bytes(&range));
    assert_eq!(
        dispatch_volume_filter_with_ioctl(
            &mut vol,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES),
            SectorLba(0),
            0,
            &mut trim_buf,
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_, _| Ok(()),
        ),
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0
        }
    );
    assert_eq!(vol.overlay_cache.stats(2).dirty_radix_nodes, 1);
    assert_eq!(
        vol.overlay_cache.stats(2).tier1_ram_used_bytes,
        BLOCK_SIZE as u64
    );
}

#[test]
fn test_entry_device_object_x64_abi_offsets() {
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, r#type), 0x00);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, size), 0x02);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, reference_count), 0x04);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, driver_object), 0x08);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, device_extension), 0x40);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, device_type), 0x48);
        assert_eq!(core::mem::offset_of!(DEVICE_OBJECT, stack_size), 0x4C);
    }
}
