//! Device Role Discrimination Tags for Multi-Device `openuwf.sys` Dispatch (Spec 13 §5.1)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use core::ffi::c_void;
use wdk_sys::PDEVICE_OBJECT;

/// Explicit tag stored at offset 0 of every `openuwf.sys` `DeviceExtension`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRoleTag {
    /// Control Device Object (`\Device\OpenUWFControl`) handling user-mode `IOCTL_OUWF_*`.
    Control = 0x4F43_444F,
    /// Attached Volume Upper Filter Device Object (FiDO) filtering sector I/O.
    VolumeFilter = 0x4F46_4944,
}

/// Common `#[repr(C)]` header placed at byte offset 0 of every device extension allocated by
/// `openuwf.sys` so WDM dispatchers safely discriminate CDO vs. FiDO IRPs.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DeviceExtensionHeader {
    pub role: DeviceRoleTag,
}

/// Identifies the role of `device_object` by reading offset 0 of its `DeviceExtension`.
///
/// # Safety
/// - `device_object` must be either null or point to a live `DEVICE_OBJECT` created by
///   `openuwf.sys` with at least `size_of::<DeviceExtensionHeader>()` bytes in `DeviceExtension`.
#[allow(unsafe_code)]
pub unsafe fn device_role(device_object: PDEVICE_OBJECT) -> Option<DeviceRoleTag> {
    if device_object.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `device_object` is valid; reading `DeviceExtension` checks null before deref.
    let ext_ptr: *const c_void = (*device_object).DeviceExtension;
    if ext_ptr.is_null() {
        return None;
    }
    // SAFETY: Every `openuwf.sys` device object starts with `DeviceExtensionHeader` at offset 0.
    let raw_tag = (*(ext_ptr as *const u32)).to_ne_bytes();
    let tag_u32 = u32::from_ne_bytes(raw_tag);
    if tag_u32 == DeviceRoleTag::Control as u32 {
        Some(DeviceRoleTag::Control)
    } else if tag_u32 == DeviceRoleTag::VolumeFilter as u32 {
        Some(DeviceRoleTag::VolumeFilter)
    } else {
        None
    }
}
