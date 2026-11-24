//! Unit tests for IOCTL definitions and #[repr(C)] memory layouts
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::*;

#[test]
fn test_ctl_code_bit_packing() {
    // Verified against Microsoft WDK CTL_CODE macro:
    // DeviceType = 0x8000, Access = FILE_READ_DATA (1), Function = 0x800, Method = METHOD_BUFFERED (0)
    // (0x8000 << 16) | (1 << 14) | (0x800 << 2) | 0
    // = 0x80000000 | 0x00004000 | 0x00002000 | 0 = 0x80006000
    let code = ctl_code(FILE_DEVICE_OPENUWF, 0x800, METHOD_BUFFERED, FILE_READ_DATA);
    assert_eq!(code, 0x80006000);
    assert_eq!(code, IOCTL_OUWF_GET_STATUS);

    // Read/Write Access: Access = 3 (FILE_READ_WRITE_ACCESS)
    // (0x8000 << 16) | (3 << 14) | (0x802 << 2) | 0
    // = 0x80000000 | 0x0000C000 | 0x00002008 | 0 = 0x8000E008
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
    // Natural C alignment: structs composed exclusively of u32 align to 4 bytes.
    // Structs containing u64 align to 8 bytes and pad to 64-byte cache line where specified.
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
