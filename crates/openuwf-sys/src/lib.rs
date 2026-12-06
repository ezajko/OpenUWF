//! `openuwf.sys` — Ring 0 WDM Volume Upper Filter + FltMgr Driver Entry (Spec 13)
//!
//! Connects Windows I/O Manager (`DriverEntry`, `DriverUnload`, `AddDevice`, CDO `\Device\OpenUWFControl`,
//! Volume `FiDO`, `PASSIVE_LEVEL` IRP workers, and `FltMgr` callbacks) to the verified `#![no_std]`
//! dispatch engine in `openuwf-driver`.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
extern crate wdk_panic;

mod device_role;
mod fltmgr;
mod volume_filter;

use alloc::boxed::Box;
use alloc::vec;
use core::mem::size_of;
use core::ptr::{addr_of_mut, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

use openuwf_driver::{
    dispatch_control_device, ControlDeviceExtension, DispatchAction, IrpMajorFunction,
};
use wdk_alloc::WdkAllocator;
use wdk_sys::ntddk::{
    IoCreateDevice, IoCreateSymbolicLink, IoDeleteDevice, IoDeleteSymbolicLink, IofCompleteRequest,
    KeAcquireSpinLockRaiseToDpc, KeInitializeSpinLock, KeReleaseSpinLock, RtlInitUnicodeString,
};
use wdk_sys::{
    DO_DEVICE_INITIALIZING, FILE_DEVICE_SECURE_OPEN, FILE_DEVICE_UNKNOWN, IO_NO_INCREMENT,
    IO_STACK_LOCATION, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL,
    IRP_MJ_FLUSH_BUFFERS, IRP_MJ_PNP, IRP_MJ_POWER, IRP_MJ_READ, IRP_MJ_WRITE, KIRQL, KSPIN_LOCK,
    NTSTATUS, PCUNICODE_STRING, PDEVICE_OBJECT, PDRIVER_OBJECT, PIRP,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_DEVICE_STATE,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, UNICODE_STRING,
};

use crate::device_role::{device_role, DeviceExtensionHeader, DeviceRoleTag};
use crate::fltmgr::{initialize_minifilter, shutdown_minifilter, MinifilterConfig};
use crate::volume_filter::{
    add_device, handle_volume_device_control, handle_volume_passthrough, handle_volume_pnp,
    handle_volume_power, handle_volume_rw_flush, set_global_protection_frozen,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

/// Upper bound enforced on single `METHOD_BUFFERED` IOCTL scratch allocation (`64 KiB`).
const DEFAULT_MAX_IOCTL_BUFFER_BYTES: usize = 65_536;

/// UTF-16 NUL-terminated `\Device\OpenUWFControl` object path.
const DEVICE_NAME_UTF16: &[u16] = &[
    b'\\' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b'\\' as u16,
    b'O' as u16,
    b'p' as u16,
    b'e' as u16,
    b'n' as u16,
    b'U' as u16,
    b'W' as u16,
    b'F' as u16,
    b'C' as u16,
    b'o' as u16,
    b'n' as u16,
    b't' as u16,
    b'r' as u16,
    b'o' as u16,
    b'l' as u16,
    0,
];

/// UTF-16 NUL-terminated `\DosDevices\OpenUWFControl` Win32 symbolic link path.
const DOS_SYMLINK_UTF16: &[u16] = &[
    b'\\' as u16,
    b'D' as u16,
    b'o' as u16,
    b's' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b's' as u16,
    b'\\' as u16,
    b'O' as u16,
    b'p' as u16,
    b'e' as u16,
    b'n' as u16,
    b'U' as u16,
    b'W' as u16,
    b'F' as u16,
    b'C' as u16,
    b'o' as u16,
    b'n' as u16,
    b't' as u16,
    b'r' as u16,
    b'o' as u16,
    b'l' as u16,
    0,
];

#[repr(C)]
struct ControlDeviceState {
    spin_lock: KSPIN_LOCK,
    cdo: ControlDeviceExtension,
    device_object: PDEVICE_OBJECT,
    symbolic_link_created: bool,
}

static G_CONTROL_STATE: AtomicPtr<ControlDeviceState> = AtomicPtr::new(null_mut());

struct SpinLockGuard<'a> {
    lock: *mut KSPIN_LOCK,
    old_irql: KIRQL,
    cdo: &'a mut ControlDeviceExtension,
}

impl<'a> SpinLockGuard<'a> {
    #[allow(unsafe_code)]
    unsafe fn acquire(state: &'a mut ControlDeviceState) -> Self {
        let lock_ptr = addr_of_mut!(state.spin_lock);
        // SAFETY:
        // 1. Pointer Validity: `lock_ptr` points to resident non-paged pool `KSPIN_LOCK` initialized in `DriverEntry`.
        // 2. IRQL Level: Caller enters at <= `DISPATCH_LEVEL`; `KeAcquireSpinLockRaiseToDpc` raises cleanly to `DISPATCH_LEVEL`.
        // 3. Thread Synchronization: Serializes mutable access to `ControlDeviceExtension` across concurrent callers.
        // 4. Memory Ownership: Guard releases lock and restores `old_irql` unconditionally on `Drop`.
        let old_irql = KeAcquireSpinLockRaiseToDpc(lock_ptr);
        Self {
            lock: lock_ptr,
            old_irql,
            cdo: &mut state.cdo,
        }
    }
}

impl Drop for SpinLockGuard<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY:
        // 1. Pointer Validity: `self.lock` was acquired via `KeAcquireSpinLockRaiseToDpc` on resident non-paged memory.
        // 2. IRQL Level: Executes at `DISPATCH_LEVEL` and restores saved `self.old_irql`.
        // 3. Thread Synchronization: Releases spin lock prior to any `IofCompleteRequest`.
        // 4. Memory Ownership: No pool deallocations performed.
        unsafe {
            KeReleaseSpinLock(self.lock, self.old_irql);
        }
    }
}

#[allow(unsafe_code)]
unsafe fn current_stack_location(irp: PIRP) -> *mut IO_STACK_LOCATION {
    // SAFETY: Caller guarantees `irp` is a valid non-null kernel `IRP` pointer.
    (*irp)
        .Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation
}

#[allow(unsafe_code)]
unsafe fn complete_irp(irp: PIRP, status: NTSTATUS, information: usize) -> NTSTATUS {
    // SAFETY: Caller guarantees `irp` is uniquely owned by this dispatch frame and no spin locks are held.
    (*irp).IoStatus.__bindgen_anon_1.Status = status;
    (*irp).IoStatus.Information = information as _;
    IofCompleteRequest(irp, IO_NO_INCREMENT as i8);
    status
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_create_close_cleanup(
    device_object: PDEVICE_OBJECT,
    irp: PIRP,
) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => handle_volume_passthrough(device_object, irp),
        _ => complete_irp(irp, STATUS_SUCCESS, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_device_control(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    if let Some(DeviceRoleTag::VolumeFilter) = device_role(device_object) {
        return handle_volume_device_control(device_object, irp);
    }

    let state_ptr = G_CONTROL_STATE.load(Ordering::SeqCst);
    if state_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }

    let stack = current_stack_location(irp);
    if stack.is_null() {
        return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
    }

    // SAFETY: `stack` is non-null I/O stack location for `IRP_MJ_DEVICE_CONTROL`.
    let ioctl = (*stack).Parameters.DeviceIoControl;
    let ioctl_code = ioctl.IoControlCode;
    let in_len = ioctl.InputBufferLength as usize;
    let out_len = ioctl.OutputBufferLength as usize;

    if in_len > DEFAULT_MAX_IOCTL_BUFFER_BYTES || out_len > DEFAULT_MAX_IOCTL_BUFFER_BYTES {
        return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
    }

    let sys_buf = (*irp).AssociatedIrp.SystemBuffer as *mut u8;
    if (in_len > 0 || out_len > 0) && sys_buf.is_null() {
        return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
    }

    // Copy input out of `SystemBuffer` before creating `&mut [u8]` output scratch to uphold Rust
    // aliasing guarantees (`&[u8]` and `&mut [u8]` never alias `AssociatedIrp.SystemBuffer`).
    let input_copy = if in_len > 0 {
        let mut buf = vec![0u8; in_len];
        // SAFETY: `sys_buf` is valid non-paged system buffer of at least `in_len` bytes for `METHOD_BUFFERED`.
        core::ptr::copy_nonoverlapping(sys_buf, buf.as_mut_ptr(), in_len);
        Some(buf)
    } else {
        None
    };

    let mut output_scratch = if out_len > 0 {
        Some(vec![0u8; out_len])
    } else {
        None
    };

    let (action, frozen_after) = {
        // SAFETY: `state_ptr` remains valid from `DriverEntry` until single-threaded `DriverUnload`.
        let state = &mut *state_ptr;
        let guard = SpinLockGuard::acquire(state);
        let res = dispatch_control_device(
            guard.cdo,
            IrpMajorFunction::DeviceControl,
            Some(ioctl_code),
            input_copy.as_deref(),
            output_scratch.as_deref_mut(),
        );
        (res, guard.cdo.is_active)
    };
    set_global_protection_frozen(frozen_after);

    match action {
        DispatchAction::Complete {
            status,
            information,
        } => {
            let written = if let Some(ref src) = output_scratch {
                let copy_len = information.min(src.len());
                if copy_len > 0 {
                    // SAFETY: `sys_buf` has `out_len >= src.len() >= copy_len` non-paged bytes.
                    core::ptr::copy_nonoverlapping(src.as_ptr(), sys_buf, copy_len);
                }
                copy_len
            } else {
                0
            };
            complete_irp(irp, status as NTSTATUS, written)
        }
        DispatchAction::PassThrough => complete_irp(irp, STATUS_UNSUCCESSFUL, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_read(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => {
            handle_volume_rw_flush(device_object, irp, IRP_MJ_READ)
        }
        _ => complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_write(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => {
            handle_volume_rw_flush(device_object, irp, IRP_MJ_WRITE)
        }
        _ => complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_flush_buffers(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => {
            handle_volume_rw_flush(device_object, irp, IRP_MJ_FLUSH_BUFFERS)
        }
        _ => complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_power(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => handle_volume_power(device_object, irp),
        _ => complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn dispatch_pnp(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match device_role(device_object) {
        Some(DeviceRoleTag::VolumeFilter) => handle_volume_pnp(device_object, irp),
        _ => complete_irp(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn driver_unload(_driver_object: PDRIVER_OBJECT) {
    // SAFETY:
    // 1. Pointer Validity: Invoked by I/O Manager at `PASSIVE_LEVEL` after all device handles closed.
    // 2. IRQL Level: `PASSIVE_LEVEL`, required for `FltUnregisterFilter` / `IoDeleteSymbolicLink` / `IoDeleteDevice`.
    // 3. Thread Synchronization: Single-threaded OS teardown; atomically clears `G_FLTMGR_STATE` & `G_CONTROL_STATE`.
    // 4. Memory Ownership: Unregisters FltMgr, frees symbolic link, CDO `DEVICE_OBJECT`, and boxed `ControlDeviceState`.
    shutdown_minifilter();

    let state_ptr = G_CONTROL_STATE.swap(null_mut(), Ordering::SeqCst);
    if !state_ptr.is_null() {
        let state = Box::from_raw(state_ptr);
        if state.symbolic_link_created {
            let mut dos_name = UNICODE_STRING::default();
            RtlInitUnicodeString(&mut dos_name, DOS_SYMLINK_UTF16.as_ptr());
            let _ = IoDeleteSymbolicLink(&mut dos_name);
        }
        if !state.device_object.is_null() {
            IoDeleteDevice(state.device_object);
        }
    }
}

/// Windows WDM + FltMgr Driver Entry Point (`openuwf.sys`).
///
/// # Safety
/// - Executed once by the Windows kernel loader at `PASSIVE_LEVEL`; `driver_object` must point to
///   a valid kernel-allocated `DRIVER_OBJECT`.
#[allow(unsafe_code)]
#[export_name = "DriverEntry"]
pub unsafe extern "system" fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let driver = match driver_object.as_mut() {
        Some(d) => d,
        None => return STATUS_INVALID_PARAMETER,
    };

    let mut device_name = UNICODE_STRING::default();
    let mut dos_name = UNICODE_STRING::default();
    RtlInitUnicodeString(&mut device_name, DEVICE_NAME_UTF16.as_ptr());
    RtlInitUnicodeString(&mut dos_name, DOS_SYMLINK_UTF16.as_ptr());

    let mut device_object: PDEVICE_OBJECT = null_mut();
    // SAFETY:
    // 1. Pointer Validity: `driver_object`, `&mut device_name`, and `&mut device_object` are valid.
    // 2. IRQL Level: `PASSIVE_LEVEL` inside `DriverEntry`.
    // 3. Thread Synchronization: Single-threaded driver initialization.
    // 4. Memory Ownership: OS allocates CDO with `DeviceExtensionHeader`; freed in `driver_unload` or error path below.
    let status = IoCreateDevice(
        driver_object,
        size_of::<DeviceExtensionHeader>() as u32,
        &mut device_name,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        0,
        &mut device_object,
    );
    if status < 0 || device_object.is_null() {
        return if status < 0 {
            status
        } else {
            STATUS_INSUFFICIENT_RESOURCES
        };
    }

    let cdo_ext = (*device_object).DeviceExtension as *mut DeviceExtensionHeader;
    if !cdo_ext.is_null() {
        // SAFETY: `IoCreateDevice` allocated `size_of::<DeviceExtensionHeader>()` non-paged bytes.
        core::ptr::write(
            cdo_ext,
            DeviceExtensionHeader {
                role: DeviceRoleTag::Control,
            },
        );
    }

    let boxed_state = Box::new(ControlDeviceState {
        spin_lock: 0,
        cdo: ControlDeviceExtension::new(),
        device_object,
        symbolic_link_created: false,
    });
    let state_ptr = Box::into_raw(boxed_state);
    // SAFETY: `state_ptr` points to resident non-paged pool allocation; initialized prior to any IRP.
    KeInitializeSpinLock(addr_of_mut!((*state_ptr).spin_lock));

    // SAFETY: Both `UNICODE_STRING`s reference static NUL-terminated UTF-16 constants at `PASSIVE_LEVEL`.
    let link_status = IoCreateSymbolicLink(&mut dos_name, &mut device_name);
    if link_status < 0 {
        let _ = Box::from_raw(state_ptr);
        IoDeleteDevice(device_object);
        return link_status;
    }
    (*state_ptr).symbolic_link_created = true;
    G_CONTROL_STATE.store(state_ptr, Ordering::SeqCst);

    let flt_status = initialize_minifilter(driver_object, MinifilterConfig::default());
    if flt_status < 0 {
        driver_unload(driver_object);
        return flt_status;
    }

    // Clear initialization bit and install complete WDM CDO + FiDO dispatch table.
    (*device_object).Flags &= !DO_DEVICE_INITIALIZING;
    if let Some(drv_ext) = driver.DriverExtension.as_mut() {
        drv_ext.AddDevice = Some(add_device);
    }
    driver.DriverUnload = Some(driver_unload);
    driver.MajorFunction[IRP_MJ_CREATE as usize] = Some(dispatch_create_close_cleanup);
    driver.MajorFunction[IRP_MJ_CLOSE as usize] = Some(dispatch_create_close_cleanup);
    driver.MajorFunction[IRP_MJ_CLEANUP as usize] = Some(dispatch_create_close_cleanup);
    driver.MajorFunction[IRP_MJ_READ as usize] = Some(dispatch_read);
    driver.MajorFunction[IRP_MJ_WRITE as usize] = Some(dispatch_write);
    driver.MajorFunction[IRP_MJ_FLUSH_BUFFERS as usize] = Some(dispatch_flush_buffers);
    driver.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(dispatch_device_control);
    driver.MajorFunction[IRP_MJ_POWER as usize] = Some(dispatch_power);
    driver.MajorFunction[IRP_MJ_PNP as usize] = Some(dispatch_pnp);

    STATUS_SUCCESS
}
