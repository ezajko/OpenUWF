//! FltMgr Filesystem Minifilter Registration & Pre-Operation Engine (Spec 13 §5.4)
//!
//! Links against `fltMgr.lib` (`FltRegisterFilter`, `FltStartFiltering`, `FltUnregisterFilter`,
//! `FltGetFileNameInformation`, `FltReleaseFileNameInformation`) and enforces path exclusions,
//! live commits, and swap-file tamper protection above `ntfs.sys`.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use alloc::boxed::Box;
use alloc::string::String;
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

use openuwf_driver::{MinifilterDecision, MinifilterExclusionTable};
use wdk_sys::ntddk::{KeAcquireSpinLockRaiseToDpc, KeInitializeSpinLock, KeReleaseSpinLock};
use wdk_sys::{
    IO_STATUS_BLOCK, IRP_MJ_CREATE, IRP_MJ_SET_INFORMATION, KIRQL, KSPIN_LOCK, NTSTATUS,
    PDRIVER_OBJECT, STATUS_ACCESS_DENIED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_SUCCESS, UNICODE_STRING,
};

pub type PFLT_FILTER = *mut c_void;
pub type PFLT_INSTANCE = *mut c_void;
pub type PFLT_VOLUME = *mut c_void;
pub type PFLT_CONTEXT = *const c_void;
pub type FLT_PREOP_CALLBACK_STATUS = i32;
pub type FLT_POSTOP_CALLBACK_STATUS = i32;

/// `FLT_REGISTRATION_VERSION_0202` (`fltkernel.h` Win7+ ABI).
pub const DEFAULT_FLT_REGISTRATION_VERSION: u16 = 0x0202;
pub const IRP_MJ_OPERATION_END: u8 = 0x80;

pub const FLT_PREOP_SUCCESS_WITH_CALLBACK: FLT_PREOP_CALLBACK_STATUS = 0;
pub const FLT_PREOP_SUCCESS_NO_CALLBACK: FLT_PREOP_CALLBACK_STATUS = 1;
pub const FLT_PREOP_PENDING: FLT_PREOP_CALLBACK_STATUS = 2;
pub const FLT_PREOP_DISALLOW_FASTIO: FLT_PREOP_CALLBACK_STATUS = 3;
pub const FLT_PREOP_COMPLETE: FLT_PREOP_CALLBACK_STATUS = 4;

pub const FLT_FILE_NAME_NORMALIZED: u32 = 0x0000_0001;
pub const FLT_FILE_NAME_QUERY_DEFAULT: u32 = 0x0000_0100;

/// Typed configuration governing FltMgr minifilter registration and filename inspection limits.
#[derive(Debug, Clone, Copy)]
pub struct MinifilterConfig {
    pub registration_version: u16,
    pub registration_flags: u32,
    pub max_utf16_path_chars: usize,
    pub enforce_swap_tamper_protection: bool,
}

impl Default for MinifilterConfig {
    fn default() -> Self {
        Self {
            registration_version: DEFAULT_FLT_REGISTRATION_VERSION,
            registration_flags: 0,
            max_utf16_path_chars: 2048,
            enforce_swap_tamper_protection: true,
        }
    }
}

#[repr(C)]
pub struct FLT_RELATED_OBJECTS {
    pub Size: u16,
    pub TransactionContext: u16,
    pub Filter: PFLT_FILTER,
    pub Volume: PFLT_VOLUME,
    pub Instance: PFLT_INSTANCE,
    pub FileObject: *mut c_void,
    pub Transaction: *mut c_void,
}

#[repr(C)]
pub struct FLT_IO_PARAMETER_BLOCK {
    pub IrpFlags: u32,
    pub MajorFunction: u8,
    pub MinorFunction: u8,
    pub OperationFlags: u8,
    pub Reserved: u8,
    pub TargetFileObject: *mut c_void,
    pub TargetInstance: PFLT_INSTANCE,
    pub Parameters: [u64; 6],
}

#[repr(C)]
pub struct FLT_CALLBACK_DATA {
    pub Flags: u32,
    pub Thread: *mut c_void,
    pub Iopb: *mut FLT_IO_PARAMETER_BLOCK,
    pub IoStatus: IO_STATUS_BLOCK,
    pub TagData: *mut c_void,
    pub FilterContext: [*mut c_void; 4],
    pub RequestorMode: i8,
}

#[repr(C)]
pub struct FLT_FILE_NAME_INFORMATION {
    pub Size: u16,
    pub NamesParsed: u16,
    pub Format: u32,
    pub Name: UNICODE_STRING,
    pub Volume: UNICODE_STRING,
    pub Share: UNICODE_STRING,
    pub Extension: UNICODE_STRING,
    pub Stream: UNICODE_STRING,
    pub FinalComponent: UNICODE_STRING,
    pub ParentDir: UNICODE_STRING,
}

pub type PFLT_PRE_OPERATION_CALLBACK = Option<
    unsafe extern "system" fn(
        Data: *mut FLT_CALLBACK_DATA,
        FltObjects: *const FLT_RELATED_OBJECTS,
        CompletionContext: *mut *mut c_void,
    ) -> FLT_PREOP_CALLBACK_STATUS,
>;

pub type PFLT_POST_OPERATION_CALLBACK = Option<
    unsafe extern "system" fn(
        Data: *mut FLT_CALLBACK_DATA,
        FltObjects: *const FLT_RELATED_OBJECTS,
        CompletionContext: *mut c_void,
        Flags: u32,
    ) -> FLT_POSTOP_CALLBACK_STATUS,
>;

#[repr(C)]
pub struct FLT_OPERATION_REGISTRATION {
    pub MajorFunction: u8,
    pub Flags: u32,
    pub PreOperation: PFLT_PRE_OPERATION_CALLBACK,
    pub PostOperation: PFLT_POST_OPERATION_CALLBACK,
    pub Reserved1: *mut c_void,
}

// SAFETY:
// 1. Pointer Validity: Every callback entry points to a `'static` extern "system" function or null.
// 2. IRQL Level: Immutable read-only table in `.rdata`/`.data`; safe at any IRQL.
// 3. Thread Synchronization: No interior mutability exists in `FLT_OPERATION_REGISTRATION`.
// 4. Memory Ownership: Static lifetime; never freed or mutated at runtime.
#[allow(unsafe_code)]
unsafe impl Sync for FLT_OPERATION_REGISTRATION {}

#[repr(C)]
pub struct FLT_REGISTRATION {
    pub Size: u16,
    pub Version: u16,
    pub Flags: u32,
    pub ContextRegistration: *const c_void,
    pub OperationRegistration: *const FLT_OPERATION_REGISTRATION,
    pub FilterUnloadCallback: Option<unsafe extern "system" fn(Flags: u32) -> NTSTATUS>,
    pub InstanceSetupCallback: Option<
        unsafe extern "system" fn(
            FltObjects: *const FLT_RELATED_OBJECTS,
            Flags: u32,
            VolumeDeviceType: u32,
            VolumeFilesystemType: i32,
        ) -> NTSTATUS,
    >,
    pub InstanceQueryTeardownCallback: Option<
        unsafe extern "system" fn(FltObjects: *const FLT_RELATED_OBJECTS, Flags: u32) -> NTSTATUS,
    >,
    pub InstanceTeardownStartCallback:
        Option<unsafe extern "system" fn(FltObjects: *const FLT_RELATED_OBJECTS, Flags: u32)>,
    pub InstanceTeardownCompleteCallback:
        Option<unsafe extern "system" fn(FltObjects: *const FLT_RELATED_OBJECTS, Flags: u32)>,
    pub GenerateFileNameCallback: *const c_void,
    pub NormalizeNameComponentCallback: *const c_void,
    pub NormalizeContextCleanupCallback: *const c_void,
    pub TransactionNotificationCallback: *const c_void,
    pub NormalizeNameComponentExCallback: *const c_void,
    pub SectionNotificationCallback: *const c_void,
}

extern "system" {
    fn FltRegisterFilter(
        Filter: PDRIVER_OBJECT,
        Registration: *const FLT_REGISTRATION,
        RetFilter: *mut PFLT_FILTER,
    ) -> NTSTATUS;
    fn FltStartFiltering(Filter: PFLT_FILTER) -> NTSTATUS;
    fn FltUnregisterFilter(Filter: PFLT_FILTER);
    fn FltGetFileNameInformation(
        CallbackData: *mut FLT_CALLBACK_DATA,
        NameOptions: u32,
        FileNameInformation: *mut *mut FLT_FILE_NAME_INFORMATION,
    ) -> NTSTATUS;
    fn FltReleaseFileNameInformation(FileNameInformation: *mut FLT_FILE_NAME_INFORMATION);
}

#[repr(C)]
struct FltMgrState {
    spin_lock: KSPIN_LOCK,
    filter_handle: PFLT_FILTER,
    config: MinifilterConfig,
    table: MinifilterExclusionTable,
}

static G_FLTMGR_STATE: AtomicPtr<FltMgrState> = AtomicPtr::new(null_mut());

static OPERATION_CALLBACKS: [FLT_OPERATION_REGISTRATION; 3] = [
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_CREATE as u8,
        Flags: 0,
        PreOperation: Some(openuwf_pre_operation),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_SET_INFORMATION as u8,
        Flags: 0,
        PreOperation: Some(openuwf_pre_operation),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_OPERATION_END,
        Flags: 0,
        PreOperation: None,
        PostOperation: None,
        Reserved1: null_mut(),
    },
];

struct FltSpinGuard<'a> {
    lock: *mut KSPIN_LOCK,
    old_irql: KIRQL,
    state: &'a mut FltMgrState,
}

impl<'a> FltSpinGuard<'a> {
    #[allow(unsafe_code)]
    unsafe fn acquire(state: &'a mut FltMgrState) -> Self {
        let lock_ptr = addr_of_mut!(state.spin_lock);
        // SAFETY:
        // 1. Pointer Validity: `lock_ptr` is resident in non-paged pool `FltMgrState`.
        // 2. IRQL Level: Caller enters at <= `DISPATCH_LEVEL`; spinlock raises to `DISPATCH_LEVEL`.
        // 3. Thread Synchronization: Serializes `MinifilterExclusionTable` lookups and updates.
        // 4. Memory Ownership: Released unconditionally on `Drop`.
        let old_irql = KeAcquireSpinLockRaiseToDpc(lock_ptr);
        Self {
            lock: lock_ptr,
            old_irql,
            state,
        }
    }
}

impl Drop for FltSpinGuard<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY:
        // 1. Pointer Validity: `self.lock` points to resident `KSPIN_LOCK` acquired in `acquire`.
        // 2. IRQL Level: Restores original `self.old_irql` at `DISPATCH_LEVEL`.
        // 3. Thread Synchronization: Unlocks `FltMgrState` before callback returns to Filter Manager.
        // 4. Memory Ownership: No memory freed during unlock.
        unsafe {
            KeReleaseSpinLock(self.lock, self.old_irql);
        }
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn openuwf_pre_operation(
    data: *mut FLT_CALLBACK_DATA,
    _flt_objects: *const FLT_RELATED_OBJECTS,
    _completion_context: *mut *mut c_void,
) -> FLT_PREOP_CALLBACK_STATUS {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let state_ptr = G_FLTMGR_STATE.load(Ordering::Acquire);
    if state_ptr.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    let mut name_info: *mut FLT_FILE_NAME_INFORMATION = null_mut();
    // SAFETY:
    // 1. Pointer Validity: `data` and `&mut name_info` are valid kernel pointers for this callback.
    // 2. IRQL Level: Pre-Create/SetInfo callbacks for IRP paths invoke `FltGetFileNameInformation` cleanly.
    // 3. Thread Synchronization: Name info object is reference-counted per-call.
    // 4. Memory Ownership: Released below via `FltReleaseFileNameInformation` before return.
    let name_status = FltGetFileNameInformation(
        data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &mut name_info,
    );
    if name_status < 0 || name_info.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // SAFETY: `state_ptr` remains allocated from `initialize_minifilter` until `shutdown_minifilter`.
    let max_chars = (*state_ptr).config.max_utf16_path_chars;
    let enforce_tamper = (*state_ptr).config.enforce_swap_tamper_protection;
    let unicode_name = (*name_info).Name;
    let char_count = (unicode_name.Length as usize / 2).min(max_chars);
    let path_str = if !unicode_name.Buffer.is_null() && char_count > 0 {
        // SAFETY: `Name.Buffer` holds at least `Length / 2` valid UTF-16 code units until release.
        let slice = core::slice::from_raw_parts(unicode_name.Buffer, char_count);
        Some(String::from_utf16_lossy(slice))
    } else {
        None
    };

    // SAFETY: `name_info` succeeded above and must always be released once done reading `Name`.
    FltReleaseFileNameInformation(name_info);

    let Some(path) = path_str else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    };

    // SAFETY: `data.Iopb` is valid when FltMgr invokes pre-operation callbacks.
    let is_modifying = if !(*data).Iopb.is_null() {
        (*(*data).Iopb).MajorFunction == IRP_MJ_SET_INFORMATION as u8
    } else {
        false
    };

    let decision = {
        // SAFETY: `state_ptr` is resident in non-paged pool and synchronized by `FltSpinGuard`.
        let guard = FltSpinGuard::acquire(&mut *state_ptr);
        guard.state.table.evaluate_path(&path, is_modifying)
    };

    match decision {
        MinifilterDecision::DenySwapTamper if enforce_tamper => {
            // SAFETY: Short-circuiting `data` before passing down; caller owns `IoStatus` here.
            (*data).IoStatus.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
            (*data).IoStatus.Information = 0;
            FLT_PREOP_COMPLETE
        }
        _ => FLT_PREOP_SUCCESS_NO_CALLBACK,
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn openuwf_instance_setup(
    _flt_objects: *const FLT_RELATED_OBJECTS,
    _flags: u32,
    _volume_device_type: u32,
    _volume_filesystem_type: i32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

#[allow(unsafe_code)]
unsafe extern "system" fn openuwf_filter_unload(_flags: u32) -> NTSTATUS {
    shutdown_minifilter();
    STATUS_SUCCESS
}

/// Registers and starts the OpenUWF FltMgr filesystem minifilter (`PASSIVE_LEVEL`).
///
/// Note: Returns `STATUS_SUCCESS` or a specific NTSTATUS error if FltMgr registration fails
/// (allowing `DriverEntry` to log/handle cleanly without leaking handles).
///
/// # Safety
/// - Must execute once at `PASSIVE_LEVEL` inside `DriverEntry` with a valid `driver_object`.
#[allow(unsafe_code)]
pub unsafe fn initialize_minifilter(
    driver_object: PDRIVER_OBJECT,
    config: MinifilterConfig,
) -> NTSTATUS {
    if driver_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let boxed = Box::new(FltMgrState {
        spin_lock: 0,
        filter_handle: null_mut(),
        config,
        table: MinifilterExclusionTable::new(),
    });
    let state_ptr = Box::into_raw(boxed);
    // SAFETY: `state_ptr` resides in non-paged pool for the lifetime of the driver.
    KeInitializeSpinLock(addr_of_mut!((*state_ptr).spin_lock));

    let registration = FLT_REGISTRATION {
        Size: core::mem::size_of::<FLT_REGISTRATION>() as u16,
        Version: config.registration_version,
        Flags: config.registration_flags,
        ContextRegistration: null_mut(),
        OperationRegistration: OPERATION_CALLBACKS.as_ptr(),
        FilterUnloadCallback: Some(openuwf_filter_unload),
        InstanceSetupCallback: Some(openuwf_instance_setup),
        InstanceQueryTeardownCallback: None,
        InstanceTeardownStartCallback: None,
        InstanceTeardownCompleteCallback: None,
        GenerateFileNameCallback: null_mut(),
        NormalizeNameComponentCallback: null_mut(),
        NormalizeContextCleanupCallback: null_mut(),
        TransactionNotificationCallback: null_mut(),
        NormalizeNameComponentExCallback: null_mut(),
        SectionNotificationCallback: null_mut(),
    };

    let mut filter_handle: PFLT_FILTER = null_mut();
    // SAFETY:
    // 1. Pointer Validity: `driver_object`, `&registration`, and `&mut filter_handle` are valid.
    // 2. IRQL Level: `PASSIVE_LEVEL` during `DriverEntry`.
    // 3. Thread Synchronization: Single-threaded driver initialization.
    // 4. Memory Ownership: On failure below, `state_ptr` is reclaimed via `Box::from_raw`.
    let reg_status = FltRegisterFilter(driver_object, &registration, &mut filter_handle);
    if reg_status < 0 || filter_handle.is_null() {
        let _ = Box::from_raw(state_ptr);
        return if reg_status < 0 {
            reg_status
        } else {
            STATUS_INSUFFICIENT_RESOURCES
        };
    }

    (*state_ptr).filter_handle = filter_handle;
    G_FLTMGR_STATE.store(state_ptr, Ordering::SeqCst);

    // SAFETY: `filter_handle` was just returned non-null by `FltRegisterFilter` at `PASSIVE_LEVEL`.
    let start_status = FltStartFiltering(filter_handle);
    if start_status < 0 {
        shutdown_minifilter();
        return start_status;
    }

    STATUS_SUCCESS
}

/// Synchronizes the FltMgr exclusion list from the Control Device Object's active state.
///
/// # Safety
/// - Safe to call at `<= DISPATCH_LEVEL` after `initialize_minifilter`.
#[allow(unsafe_code)]
pub unsafe fn sync_exclusions<S: AsRef<str>>(exclusions: &[S], swap_path: Option<&str>) {
    let state_ptr = G_FLTMGR_STATE.load(Ordering::Acquire);
    if state_ptr.is_null() {
        return;
    }
    // SAFETY: `state_ptr` remains resident until `shutdown_minifilter`; protected by spinlock.
    let guard = FltSpinGuard::acquire(&mut *state_ptr);
    guard.state.table.clear_exclusions();
    for entry in exclusions {
        let _ = guard.state.table.add_exclusion(entry.as_ref());
    }
    if let Some(swap) = swap_path {
        guard.state.table.set_protected_swap_path(swap);
    }
}

/// Unregisters the FltMgr filter and frees `G_FLTMGR_STATE` idempotently (`PASSIVE_LEVEL`).
///
/// # Safety
/// - Must run at `PASSIVE_LEVEL` (`FilterUnloadCallback` or `DriverUnload`).
#[allow(unsafe_code)]
pub unsafe fn shutdown_minifilter() {
    let state_ptr = G_FLTMGR_STATE.swap(null_mut(), Ordering::SeqCst);
    if !state_ptr.is_null() {
        // SAFETY: Uniquely owns `state_ptr` after atomic swap.
        let mut state = Box::from_raw(state_ptr);
        if !state.filter_handle.is_null() {
            // SAFETY: Unregisters valid filter handle at `PASSIVE_LEVEL`.
            FltUnregisterFilter(state.filter_handle);
            state.filter_handle = null_mut();
        }
    }
}
