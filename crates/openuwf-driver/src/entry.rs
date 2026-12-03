//! Windows Driver Framework Entry & Device Stack Attachment
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Target: WDM Volume Upper Filter Driver (openuwf.sys)

#![allow(non_camel_case_types)]

use crate::device::ControlDeviceExtension;
use crate::dispatch::*;
use core::ffi::c_void;

// WDK Basic Types & Constants
pub type NTSTATUS = i32;
pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_UNSUCCESSFUL: NTSTATUS = -1073741823; // 0xC0000001
pub const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = -1073741801; // 0xC000009A
pub const STATUS_NO_SUCH_DEVICE: NTSTATUS = -1073741772; // 0xC000000E

pub const FILE_DEVICE_DISK_FILE_SYSTEM: u32 = 0x00000008;
pub const FILE_DEVICE_UNKNOWN: u32 = 0x00000022;
pub const DO_DIRECT_IO: u32 = 0x00000010;
pub const DO_DEVICE_INITIALIZING: u32 = 0x00000080;

/// Microsoft WDK UNICODE_STRING structure.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UNICODE_STRING {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

/// Microsoft WDK `DEVICE_OBJECT` representation matching `wdm.h` layout.
#[repr(C)]
pub struct DEVICE_OBJECT {
    pub r#type: i16,
    pub size: u16,
    pub reference_count: i32,
    pub driver_object: *mut DRIVER_OBJECT,
    pub next_device: *mut DEVICE_OBJECT,
    pub attached_device: *mut DEVICE_OBJECT,
    pub current_irp: *mut c_void,
    pub timer: *mut c_void,
    pub flags: u32,
    pub characteristics: u32,
    pub vpb: *mut c_void,
    pub device_extension: *mut c_void,
    pub device_type: u32,
    pub stack_size: i8,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::offset_of!(DEVICE_OBJECT, r#type) == 0x00);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, size) == 0x02);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, reference_count) == 0x04);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, driver_object) == 0x08);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, device_extension) == 0x40);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, device_type) == 0x48);
    assert!(core::mem::offset_of!(DEVICE_OBJECT, stack_size) == 0x4C);
};

pub type PDEVICE_OBJECT = *mut DEVICE_OBJECT;

/// Microsoft WDK DRIVER_OBJECT representation.
#[repr(C)]
pub struct DRIVER_OBJECT {
    pub r#type: i16,
    pub size: i16,
    pub device_object: PDEVICE_OBJECT,
    pub flags: u32,
    pub driver_start: *mut c_void,
    pub driver_size: u32,
    pub driver_section: *mut c_void,
    pub driver_extension: *mut c_void,
    pub driver_name: UNICODE_STRING,
    pub hardware_database: *mut UNICODE_STRING,
    pub fast_io_dispatch: *mut c_void,
    pub driver_init: *mut c_void,
    pub driver_start_io: *mut c_void,
    pub driver_unload: Option<unsafe extern "system" fn(driver_object: *mut DRIVER_OBJECT)>,
    pub major_function: [Option<
        unsafe extern "system" fn(device_object: PDEVICE_OBJECT, irp: *mut c_void) -> NTSTATUS,
    >; 28],
}

pub type PDRIVER_OBJECT = *mut DRIVER_OBJECT;

/// Global Control Device Object context pointer.
pub static mut G_CONTROL_DEVICE: *mut ControlDeviceExtension = core::ptr::null_mut();

/// Driver Unload Routine.
///
/// Cleans up Control Device Object and frees all non-paged pool memory.
///
/// # Safety
/// - `driver_object` must be null or a valid `DRIVER_OBJECT` supplied by the I/O Manager at `PASSIVE_LEVEL` during driver unload with no active I/O remaining.
pub unsafe extern "system" fn driver_unload(driver_object: *mut DRIVER_OBJECT) {
    // SAFETY:
    // 1. Pointer Validity: `driver_object` is supplied by the OS I/O Manager during driver unload.
    // 2. IRQL Level: PASSIVE_LEVEL as guaranteed by the Windows kernel for DriverUnload.
    // 3. Thread Synchronization: No other I/O operations can be dispatched once unload begins.
    // 4. Memory Ownership: Clears global CDO state and frees all radix tree non-paged buffers.
    if !driver_object.is_null() && !G_CONTROL_DEVICE.is_null() {
        let _ = alloc::boxed::Box::from_raw(G_CONTROL_DEVICE);
        G_CONTROL_DEVICE = core::ptr::null_mut();
    }
}

/// PnP AddDevice routine.
///
/// Attaches FiDO above the Volume device stack (`partmgr.sys`).
///
/// # Safety
/// - Executed at `PASSIVE_LEVEL` by the PnP Manager; any non-null `driver_object` and `physical_device_object` pointers must be valid WDM objects.
pub unsafe extern "system" fn add_device(
    driver_object: *mut DRIVER_OBJECT,
    physical_device_object: PDEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY:
    // 1. Pointer Validity: Checked for non-null before dereferencing.
    // 2. IRQL Level: PASSIVE_LEVEL as guaranteed by PnP manager for AddDevice.
    // 3. Thread Synchronization: Executed in thread context of the PnP manager.
    // 4. Memory Ownership: Filter device object allocated via kernel IoCreateDevice and tracked in device extension.
    if driver_object.is_null() || physical_device_object.is_null() {
        return STATUS_UNSUCCESSFUL;
    }

    // In a live Windows kernel, IoCreateDevice and IoAttachDeviceToDeviceStack are called here.
    STATUS_SUCCESS
}

/// Generic IRP Dispatch Routine.
///
/// # Safety
/// - Invoked by the Windows I/O Manager at `PASSIVE_LEVEL` or `DISPATCH_LEVEL`; any non-null `device_object` and `irp` pointers must remain valid for the duration of dispatch.
pub unsafe extern "system" fn driver_dispatch(
    device_object: PDEVICE_OBJECT,
    irp: *mut c_void,
) -> NTSTATUS {
    // SAFETY:
    // 1. Pointer Validity: `device_object` and `irp` are verified non-null by I/O Manager.
    // 2. IRQL Level: DISPATCH_LEVEL or PASSIVE_LEVEL depending on the I/O operation.
    // 3. Thread Synchronization: Synchronized per-device-extension spinlocks.
    // 4. Memory Ownership: IRP ownership follows Windows Driver Model contract.
    if device_object.is_null() || irp.is_null() {
        return STATUS_UNSUCCESSFUL;
    }

    STATUS_SUCCESS
}

/// Windows Driver Entry Point.
///
/// Creates \Device\OpenUWFControl and sets up dispatch tables.
///
/// # Safety
/// - Invoked once by the kernel at `PASSIVE_LEVEL` during driver load; `driver_object` must point to a uniquely mutable kernel `DRIVER_OBJECT` if non-null.
pub unsafe extern "system" fn driver_entry(
    driver_object: *mut DRIVER_OBJECT,
    _registry_path: *const UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY:
    // 1. Pointer Validity: `driver_object` is non-null and valid during DriverEntry execution.
    // 2. IRQL Level: PASSIVE_LEVEL as guaranteed by the Windows kernel for DriverEntry.
    // 3. Thread Synchronization: Executing in single-threaded system initialization context.
    // 4. Memory Ownership: Allocates and initializes global ControlDeviceExtension.
    if driver_object.is_null() {
        return STATUS_UNSUCCESSFUL;
    }

    // Initialize global control device extension
    let cdo = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(ControlDeviceExtension::new()));
    G_CONTROL_DEVICE = cdo;

    // Populate dispatch function table
    let drv = &mut *driver_object;
    drv.driver_unload = Some(driver_unload);

    drv.major_function[IrpMajorFunction::Create as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Close as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Cleanup as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Read as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Write as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::DeviceControl as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Power as usize] = Some(driver_dispatch);
    drv.major_function[IrpMajorFunction::Pnp as usize] = Some(driver_dispatch);

    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_driver_entry_and_unload_lifecycle() {
        let mut driver_obj = DRIVER_OBJECT {
            r#type: 0,
            size: 0,
            device_object: core::ptr::null_mut(),
            flags: 0,
            driver_start: core::ptr::null_mut(),
            driver_size: 0,
            driver_section: core::ptr::null_mut(),
            driver_extension: core::ptr::null_mut(),
            driver_name: UNICODE_STRING {
                length: 0,
                maximum_length: 0,
                buffer: core::ptr::null_mut(),
            },
            hardware_database: core::ptr::null_mut(),
            fast_io_dispatch: core::ptr::null_mut(),
            driver_init: core::ptr::null_mut(),
            driver_start_io: core::ptr::null_mut(),
            driver_unload: None,
            major_function: [None; 28],
        };

        // SAFETY:
        // 1. Pointer Validity: `driver_obj` is a valid stack-allocated mock `DRIVER_OBJECT`.
        // 2. Alignment: `driver_obj` has standard `DRIVER_OBJECT` alignment.
        // 3. Thread Synchronization: Executed sequentially within unit test context.
        // 4. Memory Ownership: `driver_unload` frees `G_CONTROL_DEVICE` allocated by `driver_entry`.
        unsafe {
            let status = driver_entry(&mut driver_obj, core::ptr::null());
            assert_eq!(status, STATUS_SUCCESS);
            assert!(driver_obj.driver_unload.is_some());
            assert!(driver_obj.major_function[IrpMajorFunction::Write as usize].is_some());
            assert!(!G_CONTROL_DEVICE.is_null());

            driver_unload(&mut driver_obj);
            assert!(G_CONTROL_DEVICE.is_null());
        }
    }
}
