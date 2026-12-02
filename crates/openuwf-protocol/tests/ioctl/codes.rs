//! IOCTL Code Bitmasking & #[repr(C)] ABI Alignment Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::HashSet;

use openuwf_protocol::*;

#[test]
fn test_ctl_code_bit_packing() {
    let code = ctl_code(FILE_DEVICE_OPENUWF, 0x800, METHOD_BUFFERED, FILE_READ_DATA);
    assert_eq!(code, 0x80006000);
    assert_eq!(code, IOCTL_OUWF_GET_STATUS);

    let write_code = ctl_code(
        FILE_DEVICE_OPENUWF,
        0x802,
        METHOD_BUFFERED,
        FILE_READ_WRITE_ACCESS,
    );
    assert_eq!(write_code, 0x8000E008);
    assert_eq!(write_code, IOCTL_OUWF_SET_NEXT_STATE);
}

#[test]
fn test_struct_sizes_and_alignments() {
    assert_eq!(core::mem::size_of::<OuwfBasicReply>(), 16);
    assert_eq!(core::mem::align_of::<OuwfBasicReply>(), 4);

    assert_eq!(core::mem::size_of::<OuwfStatusReply>(), 64);
    assert_eq!(core::mem::align_of::<OuwfStatusReply>(), 8);

    assert_eq!(core::mem::size_of::<OuwfOverlayStatsReply>(), 64);
    assert_eq!(core::mem::align_of::<OuwfOverlayStatsReply>(), 8);

    assert_eq!(core::mem::size_of::<OuwfSetStateReq>(), 16);
    assert_eq!(core::mem::align_of::<OuwfSetStateReq>(), 4);

    assert_eq!(core::mem::size_of::<OuwfOverlayConfigReq>(), 32);
    assert_eq!(core::mem::align_of::<OuwfOverlayConfigReq>(), 8);

    assert_eq!(core::mem::size_of::<OuwfExtentReq>(), 32);
    assert_eq!(core::mem::align_of::<OuwfExtentReq>(), 8);

    assert_eq!(core::mem::size_of::<OuwfAntiTamperReq>(), 16);
    assert_eq!(core::mem::align_of::<OuwfAntiTamperReq>(), 4);

    assert_eq!(core::mem::size_of::<OuwfSwapExtentDescriptor>(), 24);
    assert_eq!(core::mem::align_of::<OuwfSwapExtentDescriptor>(), 8);

    assert_eq!(core::mem::size_of::<OuwfSwapConfigReq>(), 400);
    assert_eq!(core::mem::align_of::<OuwfSwapConfigReq>(), 8);

    assert_eq!(core::mem::size_of::<OuwfBootSuperblock>(), 512);
    assert_eq!(core::mem::align_of::<OuwfBootSuperblock>(), 8);
}

#[test]
fn test_struct_defaults_and_magic() {
    let status = OuwfStatusReply::default();
    assert_eq!(status.magic, OUWF_PROTOCOL_MAGIC);
    assert_eq!(status.protocol_version, OUWF_PROTOCOL_VERSION);

    let overlay = OuwfOverlayStatsReply::default();
    assert_eq!(overlay.magic, OUWF_PROTOCOL_MAGIC);

    let basic = OuwfBasicReply::default();
    assert_eq!(basic.magic, OUWF_PROTOCOL_MAGIC);
    assert_eq!(basic.status_code, 0);
}

#[test]
fn test_ioctl_bitmasking_and_all_codes_distinct() {
    let clean = ctl_code(0x8000, 0x801, 0x0, 0x3);
    let dirty = ctl_code(0x1_8000, 0x1801, 0x4, 0x7);
    assert_eq!(clean, dirty);

    let codes = [
        IOCTL_OUWF_GET_STATUS,
        IOCTL_OUWF_GET_OVERLAY_STATS,
        IOCTL_OUWF_SET_NEXT_STATE,
        IOCTL_OUWF_SET_OVERLAY_CONFIG,
        IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
        IOCTL_OUWF_COMMIT_EXTENTS,
        IOCTL_OUWF_SET_ANTITAMPER,
        IOCTL_OUWF_SET_SWAP_EXTENTS,
        IOCTL_OUWF_WRITE_SUPERBLOCK,
        IOCTL_OUWF_READ_SUPERBLOCK,
    ];
    let unique: HashSet<u32> = codes.into_iter().collect();
    assert_eq!(unique.len(), 10);
}
