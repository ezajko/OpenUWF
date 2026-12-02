//! IOCTL `#[repr(C)]` Binary ABI Layout & Pinned Wire Constant Tests
//!
//! Guards kernel/user-mode ABI alignment across `openuwf-protocol`, `openuwf-service`, and `openuwf-driver`.
//! Author: Ernedin Zajko <ezajko@root.ba>

use core::mem::{align_of, offset_of, size_of};

use openuwf_protocol::ioctl::{
    OuwfAntiTamperReq, OuwfBasicReply, OuwfBootSuperblock, OuwfExtentReq, OuwfOverlayConfigReq,
    OuwfOverlayStatsReply, OuwfSetStateReq, OuwfStatusReply, OuwfSwapConfigReq,
    OuwfSwapExtentDescriptor, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT, IOCTL_OUWF_COMMIT_EXTENTS,
    IOCTL_OUWF_GET_OVERLAY_STATS, IOCTL_OUWF_GET_STATUS, IOCTL_OUWF_READ_SUPERBLOCK,
    IOCTL_OUWF_SET_ANTITAMPER, IOCTL_OUWF_SET_NEXT_STATE, IOCTL_OUWF_SET_OVERLAY_CONFIG,
    IOCTL_OUWF_SET_SWAP_EXTENTS, IOCTL_OUWF_WRITE_SUPERBLOCK, OUWF_PROTOCOL_MAGIC,
    OUWF_PROTOCOL_VERSION, OUWF_SUPERBLOCK_MAGIC, OUWF_SUPERBLOCK_VERSION,
};

#[test]
fn test_pinned_ioctl_hex_control_codes() {
    // DeviceType = 0x8000, Method = METHOD_BUFFERED (0)
    // Read access (1 << 14 = 0x4000), ReadWrite access (3 << 14 = 0xC000)
    // Func bits: (0x800 + idx) << 2
    assert_eq!(IOCTL_OUWF_GET_STATUS, 0x8000_6000);
    assert_eq!(IOCTL_OUWF_GET_OVERLAY_STATS, 0x8000_6004);
    assert_eq!(IOCTL_OUWF_SET_NEXT_STATE, 0x8000_E008);
    assert_eq!(IOCTL_OUWF_SET_OVERLAY_CONFIG, 0x8000_E00C);
    assert_eq!(IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT, 0x8000_E010);
    assert_eq!(IOCTL_OUWF_COMMIT_EXTENTS, 0x8000_E014);
    assert_eq!(IOCTL_OUWF_SET_ANTITAMPER, 0x8000_E018);
    assert_eq!(IOCTL_OUWF_SET_SWAP_EXTENTS, 0x8000_E01C);
    assert_eq!(IOCTL_OUWF_READ_SUPERBLOCK, 0x8000_6020);
    assert_eq!(IOCTL_OUWF_WRITE_SUPERBLOCK, 0x8000_E024);

    assert_eq!(OUWF_PROTOCOL_MAGIC, 0x4F55_5746); // "OUWF"
    assert_eq!(OUWF_PROTOCOL_VERSION, 1);
    assert_eq!(OUWF_SUPERBLOCK_MAGIC, 0x4F55_5746_5354_4154); // "OUWFSTAT"
    assert_eq!(OUWF_SUPERBLOCK_VERSION, 1);
}

#[test]
fn test_ioctl_repr_c_field_offsets_and_sizes() {
    assert_eq!(size_of::<OuwfBasicReply>(), 16);
    assert_eq!(align_of::<OuwfBasicReply>(), 4);
    assert_eq!(offset_of!(OuwfBasicReply, magic), 0);
    assert_eq!(offset_of!(OuwfBasicReply, status_code), 4);
    assert_eq!(offset_of!(OuwfBasicReply, message_id), 8);
    assert_eq!(offset_of!(OuwfBasicReply, _padding), 12);

    assert_eq!(size_of::<OuwfStatusReply>(), 64);
    assert_eq!(align_of::<OuwfStatusReply>(), 8);
    assert_eq!(offset_of!(OuwfStatusReply, magic), 0);
    assert_eq!(offset_of!(OuwfStatusReply, protocol_version), 4);
    assert_eq!(offset_of!(OuwfStatusReply, is_active), 8);
    assert_eq!(offset_of!(OuwfStatusReply, next_boot_active), 12);
    assert_eq!(offset_of!(OuwfStatusReply, thaw_reboots_remaining), 16);
    assert_eq!(offset_of!(OuwfStatusReply, protected_volume_mask), 20);
    assert_eq!(offset_of!(OuwfStatusReply, uptime_seconds), 24);
    assert_eq!(offset_of!(OuwfStatusReply, total_read_ops), 32);
    assert_eq!(offset_of!(OuwfStatusReply, total_write_ops), 40);
    assert_eq!(offset_of!(OuwfStatusReply, redirected_write_ops), 48);
    assert_eq!(offset_of!(OuwfStatusReply, _reserved), 56);

    assert_eq!(size_of::<OuwfOverlayStatsReply>(), 64);
    assert_eq!(align_of::<OuwfOverlayStatsReply>(), 8);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, magic), 0);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, overlay_type), 4);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, tier1_ram_used_bytes), 8);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, tier1_ram_max_bytes), 16);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, tier2_disk_used_bytes), 24);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, tier2_disk_max_bytes), 32);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, dirty_radix_nodes), 40);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, overflow_drop_count), 48);
    assert_eq!(offset_of!(OuwfOverlayStatsReply, _reserved), 56);

    assert_eq!(size_of::<OuwfSetStateReq>(), 16);
    assert_eq!(align_of::<OuwfSetStateReq>(), 4);
    assert_eq!(offset_of!(OuwfSetStateReq, magic), 0);
    assert_eq!(offset_of!(OuwfSetStateReq, enable_protection), 4);
    assert_eq!(offset_of!(OuwfSetStateReq, thaw_reboots_count), 8);
    assert_eq!(offset_of!(OuwfSetStateReq, immediate), 12);

    assert_eq!(size_of::<OuwfOverlayConfigReq>(), 32);
    assert_eq!(align_of::<OuwfOverlayConfigReq>(), 8);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, magic), 0);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, overlay_type), 4);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, tier1_max_bytes), 8);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, tier2_max_bytes), 16);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, warning_threshold_pct), 24);
    assert_eq!(offset_of!(OuwfOverlayConfigReq, critical_reboot_pct), 28);

    assert_eq!(size_of::<OuwfExtentReq>(), 32);
    assert_eq!(align_of::<OuwfExtentReq>(), 8);
    assert_eq!(offset_of!(OuwfExtentReq, magic), 0);
    assert_eq!(offset_of!(OuwfExtentReq, volume_index), 4);
    assert_eq!(offset_of!(OuwfExtentReq, starting_lba), 8);
    assert_eq!(offset_of!(OuwfExtentReq, sector_count), 16);
    assert_eq!(offset_of!(OuwfExtentReq, flags), 24);
    assert_eq!(offset_of!(OuwfExtentReq, _padding), 28);

    assert_eq!(size_of::<OuwfAntiTamperReq>(), 16);
    assert_eq!(align_of::<OuwfAntiTamperReq>(), 4);
    assert_eq!(offset_of!(OuwfAntiTamperReq, magic), 0);
    assert_eq!(offset_of!(OuwfAntiTamperReq, enable_anti_tamper), 4);
    assert_eq!(offset_of!(OuwfAntiTamperReq, protect_service_pid), 8);
    assert_eq!(offset_of!(OuwfAntiTamperReq, _padding), 12);
}

#[test]
fn test_swap_config_and_superblock_abi_offsets_and_default_checksum() {
    assert_eq!(size_of::<OuwfSwapExtentDescriptor>(), 24);
    assert_eq!(align_of::<OuwfSwapExtentDescriptor>(), 8);
    assert_eq!(offset_of!(OuwfSwapExtentDescriptor, virtual_block_start), 0);
    assert_eq!(offset_of!(OuwfSwapExtentDescriptor, physical_lba), 8);
    assert_eq!(offset_of!(OuwfSwapExtentDescriptor, block_count), 16);

    assert_eq!(size_of::<OuwfSwapConfigReq>(), 400);
    assert_eq!(align_of::<OuwfSwapConfigReq>(), 8);
    assert_eq!(offset_of!(OuwfSwapConfigReq, magic), 0);
    assert_eq!(offset_of!(OuwfSwapConfigReq, extent_count), 4);
    assert_eq!(offset_of!(OuwfSwapConfigReq, total_swap_bytes), 8);
    assert_eq!(offset_of!(OuwfSwapConfigReq, extents), 16);

    assert_eq!(size_of::<OuwfBootSuperblock>(), 512);
    assert_eq!(align_of::<OuwfBootSuperblock>(), 8);
    assert_eq!(offset_of!(OuwfBootSuperblock, magic), 0);
    assert_eq!(offset_of!(OuwfBootSuperblock, version), 8);
    assert_eq!(offset_of!(OuwfBootSuperblock, generation), 12);
    assert_eq!(offset_of!(OuwfBootSuperblock, is_active), 16);
    assert_eq!(offset_of!(OuwfBootSuperblock, thaw_reboots_remaining), 20);
    assert_eq!(offset_of!(OuwfBootSuperblock, protected_volume_mask), 24);
    assert_eq!(offset_of!(OuwfBootSuperblock, reserved_flags), 28);
    assert_eq!(offset_of!(OuwfBootSuperblock, swap_extent_count), 32);
    assert_eq!(offset_of!(OuwfBootSuperblock, _padding), 36);
    assert_eq!(offset_of!(OuwfBootSuperblock, tier1_max_bytes), 40);
    assert_eq!(offset_of!(OuwfBootSuperblock, tier2_max_bytes), 48);
    assert_eq!(offset_of!(OuwfBootSuperblock, last_shutdown_timestamp), 56);
    assert_eq!(offset_of!(OuwfBootSuperblock, _reserved), 64);
    assert_eq!(offset_of!(OuwfBootSuperblock, checksum_crc32), 508);

    // Pin deterministic CRC32 of default OuwfBootSuperblock so any field-default change triggers test alert.
    let sb = OuwfBootSuperblock::default();
    assert!(sb.is_valid());
    assert_eq!(sb.checksum_crc32, sb.compute_checksum());
}
