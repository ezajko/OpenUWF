//! WDM Volume Upper Filter (`FiDO`), Remove Lock & `PASSIVE_LEVEL` IRP Worker Engine (Spec 13 §5.2–5.3)
//!
//! Attaches Volume Filter Device Objects above storage volume PDOs/stacks (below filesystem
//! mount / above `volsnap`/`fvevol`), guards device teardown with `IO_REMOVE_LOCK`, blocks
//! hibernation while frozen (`IRP_MJ_POWER`), offloads `DISPATCH_LEVEL` sector I/O to
//! `PASSIVE_LEVEL` `IO_WORKITEM` workers, and issues lower-stack synchronous sector I/O with
//! `SL_OVERRIDE_VERIFY_VOLUME`.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{addr_of_mut, null_mut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use openuwf_driver::{
    dispatch_volume_device_control, dispatch_volume_filter, dispatch_volume_power,
    dispatch_volume_read, CacheError, DispatchAction, IrpMajorFunction, ProtectionState, SectorLba,
    VolumeFilterExtension, BLOCK_SIZE, SECTOR_SIZE,
};
use wdk_sys::ntddk::{
    IoAcquireRemoveLockEx, IoAllocateWorkItem, IoAttachDeviceToDeviceStack,
    IoBuildSynchronousFsdRequest, IoCreateDevice, IoDeleteDevice, IoDetachDevice, IoFreeWorkItem,
    IoInitializeRemoveLockEx, IoQueueWorkItem, IoReleaseRemoveLockAndWaitEx, IoReleaseRemoveLockEx,
    IofCallDriver, IofCompleteRequest, KeInitializeEvent, KeInitializeMutex, KeReleaseMutex,
    KeSetEvent, KeWaitForSingleObject, MmMapLockedPagesSpecifyCache,
};
use wdk_sys::{
    _EVENT_TYPE, _KWAIT_REASON, _MEMORY_CACHING_TYPE, _MM_PAGE_PRIORITY, _MODE, _WORK_QUEUE_TYPE,
    DO_DEVICE_INITIALIZING, DO_DIRECT_IO, DO_POWER_PAGABLE, FILE_DEVICE_DISK, IO_NO_INCREMENT,
    IO_REMOVE_LOCK, IO_STACK_LOCATION, IO_STATUS_BLOCK, IRP_MJ_FLUSH_BUFFERS, IRP_MJ_READ,
    IRP_MJ_WRITE, IRP_MN_REMOVE_DEVICE, KEVENT, KMUTEX, LARGE_INTEGER, MDL_MAPPED_TO_SYSTEM_VA,
    MDL_SOURCE_IS_NONPAGED_POOL, NTSTATUS, PDEVICE_OBJECT, PDRIVER_OBJECT, PIO_WORKITEM, PIRP,
    PMDL, SL_OVERRIDE_VERIFY_VOLUME, SL_PENDING_RETURNED, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_DEVICE_STATE, STATUS_INVALID_PARAMETER, STATUS_MORE_PROCESSING_REQUIRED,
    STATUS_NO_SUCH_DEVICE, STATUS_PENDING, STATUS_SUCCESS,
};

use crate::device_role::{DeviceExtensionHeader, DeviceRoleTag};

/// Control flags on `IO_STACK_LOCATION.Control` for WDM completion routine invocation.
const SL_INVOKE_ON_SUCCESS: u8 = 0x40;
const SL_INVOKE_ON_ERROR: u8 = 0x80;
const SL_INVOKE_ON_CANCEL: u8 = 0x20;
const MAPPING_NO_EXECUTE_FLAG: u32 = 0x4000_0000;

/// Typed configuration for attached WDM volume filter devices.
#[derive(Debug, Clone, Copy)]
pub struct VolumeFilterConfig {
    pub remove_lock_tag: u32,
    pub remove_lock_max_minutes: u32,
    pub remove_lock_high_watermark: u32,
    pub override_verify_volume: bool,
    pub default_state_frozen: bool,
}

impl Default for VolumeFilterConfig {
    fn default() -> Self {
        Self {
            remove_lock_tag: u32::from_le_bytes(*b"OUWF"),
            remove_lock_max_minutes: 0,
            remove_lock_high_watermark: 0,
            override_verify_volume: true,
            default_state_frozen: true,
        }
    }
}

static G_NEXT_VOLUME_INDEX: AtomicU32 = AtomicU32::new(0);
static G_GLOBAL_FROZEN: AtomicBool = AtomicBool::new(true);

/// Synchronizes global protection freeze/thaw visibility from Control Device IOCTLs.
pub fn set_global_protection_frozen(frozen: bool) {
    G_GLOBAL_FROZEN.store(frozen, Ordering::Release);
}

/// Returns current lockless global protection state snapshot.
pub fn is_global_protection_frozen() -> bool {
    G_GLOBAL_FROZEN.load(Ordering::Acquire)
}

/// Device Extension attached to every `DeviceRoleTag::VolumeFilter` FiDO (`Spec 13 §5.2`).
#[repr(C)]
#[allow(dead_code)]
pub struct VolumeFilterDeviceExt {
    pub header: DeviceExtensionHeader,
    pub self_device: PDEVICE_OBJECT,
    pub lower_device: PDEVICE_OBJECT,
    pub physical_device_object: PDEVICE_OBJECT,
    pub remove_lock: IO_REMOVE_LOCK,
    pub mutex: KMUTEX,
    pub config: VolumeFilterConfig,
    pub ext: VolumeFilterExtension,
}

struct KmMutexGuard {
    mutex: *mut KMUTEX,
}

impl KmMutexGuard {
    #[allow(unsafe_code)]
    unsafe fn acquire(mutex: *mut KMUTEX) -> Self {
        // SAFETY:
        // 1. Pointer Validity: `mutex` points to non-paged resident `VolumeFilterDeviceExt.mutex`.
        // 2. IRQL Level: Caller executes inside `IO_WORKITEM` or `IRP_MJ_DEVICE_CONTROL` at `PASSIVE_LEVEL`.
        // 3. Thread Synchronization: Acquires kernel mutex without raising IRQL to `DISPATCH_LEVEL`.
        // 4. Memory Ownership: Released unconditionally on `Drop`.
        let _ = KeWaitForSingleObject(
            mutex as *mut c_void,
            _KWAIT_REASON::Executive,
            _MODE::KernelMode as i8,
            0,
            null_mut(),
        );
        Self { mutex }
    }
}

impl Drop for KmMutexGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY:
        // 1. Pointer Validity: `self.mutex` was acquired in `KmMutexGuard::acquire`.
        // 2. IRQL Level: Executed at `<= DISPATCH_LEVEL` (normally `PASSIVE_LEVEL`).
        // 3. Thread Synchronization: Releases `KMUTEX` cleanly prior to IRP completion.
        // 4. Memory Ownership: No memory freed on unlock.
        unsafe {
            KeReleaseMutex(self.mutex, 0);
        }
    }
}

#[repr(C)]
struct VolumeWorkItemContext {
    work_item: PIO_WORKITEM,
    device_object: PDEVICE_OBJECT,
    irp: PIRP,
    major_function: u32,
}

#[allow(unsafe_code)]
unsafe fn current_stack_location(irp: PIRP) -> *mut IO_STACK_LOCATION {
    // SAFETY: Caller guarantees `irp` is a valid non-null `IRP`.
    (*irp)
        .Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation
}

#[allow(unsafe_code)]
unsafe fn next_stack_location(irp: PIRP) -> *mut IO_STACK_LOCATION {
    // SAFETY: IRP stack locations grow downward; `CurrentStackLocation - 1` is lower driver slot.
    current_stack_location(irp).offset(-1)
}

#[allow(unsafe_code)]
unsafe fn io_mark_irp_pending(irp: PIRP) {
    let stack = current_stack_location(irp);
    if !stack.is_null() {
        // SAFETY: Setting `SL_PENDING_RETURNED` marks current IRP stack location before queuing work.
        (*stack).Control |= SL_PENDING_RETURNED as u8;
    }
}

#[allow(unsafe_code)]
unsafe fn io_skip_current_irp_stack_location(irp: PIRP) {
    // SAFETY: Equivalent to WDK `IoSkipCurrentIrpStackLocation` macro for synchronous pass-through.
    (*irp).CurrentLocation += 1;
    let current = current_stack_location(irp);
    (*irp)
        .Tail
        .Overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = current.offset(1);
}

#[allow(unsafe_code)]
unsafe fn io_copy_current_irp_stack_location_to_next(irp: PIRP) {
    let current = current_stack_location(irp);
    let next = next_stack_location(irp);
    // SAFETY: Both stack slots belong to `irp`; resets `Control`/`CompletionRoutine`/`Context`.
    (*next).MajorFunction = (*current).MajorFunction;
    (*next).MinorFunction = (*current).MinorFunction;
    (*next).Flags = (*current).Flags;
    (*next).Parameters = (*current).Parameters;
    (*next).FileObject = (*current).FileObject;
    (*next).Control = 0;
    (*next).CompletionRoutine = None;
    (*next).Context = null_mut();
}

#[allow(unsafe_code)]
unsafe fn complete_irp(irp: PIRP, status: NTSTATUS, information: usize) -> NTSTATUS {
    // SAFETY: Caller holds exclusive ownership of `irp` and no spinlocks/mutexes are held.
    (*irp).IoStatus.__bindgen_anon_1.Status = status;
    (*irp).IoStatus.Information = information as _;
    IofCompleteRequest(irp, IO_NO_INCREMENT as i8);
    status
}

#[allow(unsafe_code)]
unsafe fn release_remove_lock(ext: &mut VolumeFilterDeviceExt, irp: PIRP) {
    // SAFETY: Matches paired `IoAcquireRemoveLockEx` with identical `irp` tag pointer.
    IoReleaseRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
}

#[allow(unsafe_code)]
unsafe fn map_mdl_system_va(mdl: PMDL) -> *mut u8 {
    if mdl.is_null() {
        return null_mut();
    }
    // SAFETY: Reads `MdlFlags` on caller-verified `MDL` mapped/probed by Windows Storage/Volume stack.
    let flags = (*mdl).MdlFlags as u32;
    if (flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) != 0 {
        return (*mdl).MappedSystemVa as *mut u8;
    }
    // SAFETY: Maps locked physical pages as Non-Executable cached kernel virtual memory.
    MmMapLockedPagesSpecifyCache(
        mdl,
        _MODE::KernelMode as i8,
        _MEMORY_CACHING_TYPE::MmCached,
        null_mut(),
        0,
        (_MM_PAGE_PRIORITY::NormalPagePriority as u32) | MAPPING_NO_EXECUTE_FLAG,
    ) as *mut u8
}

#[allow(unsafe_code)]
unsafe extern "C" fn sync_forward_completion(
    _device_object: PDEVICE_OBJECT,
    irp: PIRP,
    context: *mut c_void,
) -> NTSTATUS {
    let event = context as *mut KEVENT;
    if !irp.is_null() && (*irp).PendingReturned != 0 {
        io_mark_irp_pending(irp);
    }
    if !event.is_null() {
        // SAFETY: `context` points to stack-resident `KEVENT` in the sleeping `volume_io_worker` frame.
        let _ = KeSetEvent(event, IO_NO_INCREMENT as i32, 0);
    }
    STATUS_MORE_PROCESSING_REQUIRED
}

#[allow(unsafe_code)]
unsafe fn forward_pended_irp_synchronously(lower_device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    let mut event: KEVENT = core::mem::zeroed();
    // SAFETY: Initializes stack-resident notification event at `PASSIVE_LEVEL`.
    KeInitializeEvent(addr_of_mut!(event), _EVENT_TYPE::NotificationEvent, 0);

    io_copy_current_irp_stack_location_to_next(irp);
    let next = next_stack_location(irp);
    // SAFETY: Installs deterministic synchronous completion event on lower driver stack frame.
    (*next).CompletionRoutine = Some(sync_forward_completion);
    (*next).Context = addr_of_mut!(event) as *mut c_void;
    (*next).Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;

    // SAFETY: Sends IRP down storage stack at `PASSIVE_LEVEL` and awaits event if `STATUS_PENDING`.
    let mut status = IofCallDriver(lower_device, irp);
    if status == STATUS_PENDING {
        let _ = KeWaitForSingleObject(
            addr_of_mut!(event) as *mut c_void,
            _KWAIT_REASON::Executive,
            _MODE::KernelMode as i8,
            0,
            null_mut(),
        );
        status = (*irp).IoStatus.__bindgen_anon_1.Status;
    }

    let info = (*irp).IoStatus.Information as usize;
    complete_irp(irp, status, info)
}

#[allow(unsafe_code)]
unsafe fn sync_lower_block_io(
    lower_device: PDEVICE_OBJECT,
    major_function: u32,
    byte_offset: u64,
    buffer: *mut u8,
    override_verify: bool,
    io_error: CacheError,
) -> Result<(), CacheError> {
    if lower_device.is_null() || buffer.is_null() {
        return Err(io_error);
    }

    let mut event: KEVENT = core::mem::zeroed();
    let mut io_status: IO_STATUS_BLOCK = core::mem::zeroed();
    let mut offset: LARGE_INTEGER = core::mem::zeroed();
    offset.QuadPart = byte_offset as i64;

    // SAFETY: Stack-allocated notification event initialized cleanly at `PASSIVE_LEVEL`.
    KeInitializeEvent(addr_of_mut!(event), _EVENT_TYPE::NotificationEvent, 0);

    // SAFETY: Allocates synchronous IRP targeting lower disk/volume driver; I/O Manager frees it on completion.
    let irp = IoBuildSynchronousFsdRequest(
        major_function,
        lower_device,
        buffer as *mut c_void,
        BLOCK_SIZE as u32,
        addr_of_mut!(offset),
        addr_of_mut!(event),
        addr_of_mut!(io_status),
    );
    if irp.is_null() {
        return Err(io_error);
    }

    if override_verify {
        let next = next_stack_location(irp);
        if !next.is_null() {
            // SAFETY: Prevents deadlocks on `DO_VERIFY_VOLUME` media during overlay/swap I/O.
            (*next).Flags |= SL_OVERRIDE_VERIFY_VOLUME as u8;
        }
    }

    // SAFETY: Executes lower driver I/O at `PASSIVE_LEVEL` and awaits synchronous completion.
    let mut status = IofCallDriver(lower_device, irp);
    if status == STATUS_PENDING {
        let _ = KeWaitForSingleObject(
            addr_of_mut!(event) as *mut c_void,
            _KWAIT_REASON::Executive,
            _MODE::KernelMode as i8,
            0,
            null_mut(),
        );
        status = io_status.__bindgen_anon_1.Status;
    }

    if status < 0 {
        Err(io_error)
    } else {
        Ok(())
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn volume_io_worker(_device_object: PDEVICE_OBJECT, raw_ctx: *mut c_void) {
    if raw_ctx.is_null() {
        return;
    }
    // SAFETY: Takes ownership of boxed `VolumeWorkItemContext` allocated when IRP was queued.
    let ctx = Box::from_raw(raw_ctx as *mut VolumeWorkItemContext);
    if !ctx.work_item.is_null() {
        // SAFETY: `work_item` was allocated by `IoAllocateWorkItem` for this single execution.
        IoFreeWorkItem(ctx.work_item);
    }

    let irp = ctx.irp;
    let fido = ctx.device_object;
    if irp.is_null() || fido.is_null() {
        return;
    }

    // SAFETY: `fido.DeviceExtension` stores `VolumeFilterDeviceExt` guarded by in-flight remove lock.
    let ext_ptr = (*fido).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        let _ = complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
        return;
    }
    let ext = &mut *ext_ptr;
    let lower_device = ext.lower_device;
    let override_verify = ext.config.override_verify_volume;

    let stack = current_stack_location(irp);
    if stack.is_null() {
        let _ = complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        release_remove_lock(ext, irp);
        return;
    }

    let (byte_offset, byte_len) = match ctx.major_function {
        IRP_MJ_READ => (
            (*stack).Parameters.Read.ByteOffset.QuadPart,
            (*stack).Parameters.Read.Length as usize,
        ),
        IRP_MJ_WRITE => (
            (*stack).Parameters.Write.ByteOffset.QuadPart,
            (*stack).Parameters.Write.Length as usize,
        ),
        _ => (0, 0),
    };

    if byte_offset < 0
        || byte_len == 0
        || !(byte_offset as u64).is_multiple_of(SECTOR_SIZE as u64)
        || !byte_len.is_multiple_of(SECTOR_SIZE)
    {
        let _ = complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        release_remove_lock(ext, irp);
        return;
    }

    let buf_ptr = if !(*irp).MdlAddress.is_null() {
        map_mdl_system_va((*irp).MdlAddress)
    } else {
        (*irp).AssociatedIrp.SystemBuffer as *mut u8
    };
    if buf_ptr.is_null() {
        let _ = complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        release_remove_lock(ext, irp);
        return;
    }

    let starting_lba = SectorLba((byte_offset as u64) / (SECTOR_SIZE as u64));
    let sector_count = (byte_len / SECTOR_SIZE) as u64;

    // SAFETY: `buf_ptr` maps non-paged `byte_len` bytes exclusively for this single I/O IRP.
    let buf_slice = core::slice::from_raw_parts_mut(buf_ptr, byte_len);

    let action = {
        let _guard = KmMutexGuard::acquire(addr_of_mut!(ext.mutex));
        ext.ext.state = if is_global_protection_frozen() {
            ProtectionState::Frozen
        } else {
            ProtectionState::Thawed
        };

        let mut base_fetcher = |block_index: u64, out_block: &mut [u8; BLOCK_SIZE]| {
            let off = block_index
                .checked_mul(BLOCK_SIZE as u64)
                .ok_or(CacheError::BaseFetchFailed)?;
            sync_lower_block_io(
                lower_device,
                IRP_MJ_READ,
                off,
                out_block.as_mut_ptr(),
                override_verify,
                CacheError::BaseFetchFailed,
            )
        };
        let mut disk_reader = |swap_lba: u64, out_block: &mut [u8; BLOCK_SIZE]| {
            let off = swap_lba
                .checked_mul(SECTOR_SIZE as u64)
                .ok_or(CacheError::DiskIoFailed)?;
            sync_lower_block_io(
                lower_device,
                IRP_MJ_READ,
                off,
                out_block.as_mut_ptr(),
                override_verify,
                CacheError::DiskIoFailed,
            )
        };
        let mut disk_writer = |swap_lba: u64, in_block: &[u8; BLOCK_SIZE]| {
            let off = swap_lba
                .checked_mul(SECTOR_SIZE as u64)
                .ok_or(CacheError::DiskIoFailed)?;
            sync_lower_block_io(
                lower_device,
                IRP_MJ_WRITE,
                off,
                in_block.as_ptr() as *mut u8,
                override_verify,
                CacheError::DiskIoFailed,
            )
        };

        match ctx.major_function {
            IRP_MJ_READ => dispatch_volume_read(
                &ext.ext,
                starting_lba,
                sector_count,
                buf_slice,
                &mut base_fetcher,
                &mut disk_reader,
            ),
            IRP_MJ_WRITE => dispatch_volume_filter(
                &mut ext.ext,
                IrpMajorFunction::Write,
                starting_lba,
                sector_count,
                buf_slice,
                &mut base_fetcher,
                &mut disk_writer,
                &mut disk_reader,
            ),
            _ => DispatchAction::PassThrough,
        }
    };

    match action {
        DispatchAction::Complete {
            status,
            information,
        } => {
            let _ = complete_irp(irp, status as NTSTATUS, information);
        }
        DispatchAction::PassThrough => {
            let _ = forward_pended_irp_synchronously(lower_device, irp);
        }
    }

    release_remove_lock(ext, irp);
}

/// WDM `AddDevice` callback creating and attaching a `VolumeFilterDeviceExt` FiDO (Spec 13 §5.2).
///
/// # Safety
/// - Executed by PnP Manager at `PASSIVE_LEVEL` with valid `driver_object` and `physical_device_object`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn add_device(
    driver_object: PDRIVER_OBJECT,
    physical_device_object: PDEVICE_OBJECT,
) -> NTSTATUS {
    if driver_object.is_null() || physical_device_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let config = VolumeFilterConfig::default();
    let mut fido: PDEVICE_OBJECT = null_mut();
    // SAFETY:
    // 1. Pointer Validity: `driver_object` and `&mut fido` are valid; extension size holds `VolumeFilterDeviceExt`.
    // 2. IRQL Level: `PASSIVE_LEVEL` in `AddDevice`.
    // 3. Thread Synchronization: Single-threaded PnP device attach per PDO.
    // 4. Memory Ownership: OS allocates non-paged `DeviceExtension`; freed in `IRP_MN_REMOVE_DEVICE` or error path.
    let status = IoCreateDevice(
        driver_object,
        size_of::<VolumeFilterDeviceExt>() as u32,
        null_mut(),
        FILE_DEVICE_DISK,
        0,
        0,
        &mut fido,
    );
    if status < 0 || fido.is_null() {
        return if status < 0 {
            status
        } else {
            STATUS_INSUFFICIENT_RESOURCES
        };
    }

    // SAFETY: Attaches FiDO cleanly onto target volume PDO stack without bypassing lower filters (`fvevol`/`volsnap`).
    let lower_device = IoAttachDeviceToDeviceStack(fido, physical_device_object);
    if lower_device.is_null() {
        IoDeleteDevice(fido);
        return STATUS_NO_SUCH_DEVICE;
    }

    (*fido).DeviceType = (*lower_device).DeviceType;
    (*fido).Flags |= (*lower_device).Flags & (DO_DIRECT_IO | DO_POWER_PAGABLE);

    let vol_index = G_NEXT_VOLUME_INDEX.fetch_add(1, Ordering::Relaxed);
    let mut inner_ext = VolumeFilterExtension::new(vol_index, lower_device as *mut c_void);
    if !config.default_state_frozen {
        inner_ext.state = ProtectionState::Thawed;
    }

    let ext_ptr = (*fido).DeviceExtension as *mut VolumeFilterDeviceExt;
    // SAFETY: `ext_ptr` is uniquely owned uninitialized non-paged pool storage of exact size.
    core::ptr::write(
        ext_ptr,
        VolumeFilterDeviceExt {
            header: DeviceExtensionHeader {
                role: DeviceRoleTag::VolumeFilter,
            },
            self_device: fido,
            lower_device,
            physical_device_object,
            remove_lock: core::mem::zeroed(),
            mutex: core::mem::zeroed(),
            config,
            ext: inner_ext,
        },
    );

    IoInitializeRemoveLockEx(
        addr_of_mut!((*ext_ptr).remove_lock),
        config.remove_lock_tag,
        config.remove_lock_max_minutes,
        config.remove_lock_high_watermark,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    KeInitializeMutex(addr_of_mut!((*ext_ptr).mutex), 0);

    (*fido).Flags &= !DO_DEVICE_INITIALIZING;
    STATUS_SUCCESS
}

/// Dispatches `IRP_MJ_READ`, `IRP_MJ_WRITE`, and `IRP_MJ_FLUSH_BUFFERS` arriving at a Volume FiDO.
///
/// # Safety
/// - `device_object` must point to an attached `DeviceRoleTag::VolumeFilter` FiDO and `irp` must be valid.
#[allow(unsafe_code)]
pub unsafe fn handle_volume_rw_flush(
    device_object: PDEVICE_OBJECT,
    irp: PIRP,
    major: u32,
) -> NTSTATUS {
    let ext_ptr = (*device_object).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    let ext = &mut *ext_ptr;

    let rem_status = IoAcquireRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        b"openuwf_vol\0".as_ptr() as *const i8,
        0,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    if rem_status < 0 {
        return complete_irp(irp, rem_status, 0);
    }

    if major == IRP_MJ_FLUSH_BUFFERS || !is_global_protection_frozen() {
        io_skip_current_irp_stack_location(irp);
        let status = IofCallDriver(ext.lower_device, irp);
        release_remove_lock(ext, irp);
        return status;
    }

    // SAFETY: Allocates work item anchored to `device_object` so it cannot vanish before callback completes.
    let work_item = IoAllocateWorkItem(device_object);
    if work_item.is_null() {
        release_remove_lock(ext, irp);
        return complete_irp(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    let ctx = Box::into_raw(Box::new(VolumeWorkItemContext {
        work_item,
        device_object,
        irp,
        major_function: major,
    }));

    io_mark_irp_pending(irp);
    // SAFETY: Transfers `irp`, `work_item`, `ctx`, and acquired remove lock cleanly to `volume_io_worker`.
    IoQueueWorkItem(
        work_item,
        Some(volume_io_worker),
        _WORK_QUEUE_TYPE::DelayedWorkQueue,
        ctx as *mut c_void,
    );
    STATUS_PENDING
}

/// Dispatches `IRP_MJ_DEVICE_CONTROL` arriving at a Volume FiDO (`TRIM` / `UNMAP` reclamation).
///
/// # Safety
/// - Must execute at `PASSIVE_LEVEL` / `<= APC_LEVEL` for TRIM interception; non-TRIM IOCTLs pass through cleanly.
#[allow(unsafe_code)]
pub unsafe fn handle_volume_device_control(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    let ext_ptr = (*device_object).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    let ext = &mut *ext_ptr;

    let rem_status = IoAcquireRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        b"openuwf_ioctl\0".as_ptr() as *const i8,
        0,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    if rem_status < 0 {
        return complete_irp(irp, rem_status, 0);
    }

    let stack = current_stack_location(irp);
    if stack.is_null() {
        release_remove_lock(ext, irp);
        return complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
    }
    let ioctl = (*stack).Parameters.DeviceIoControl;
    if ioctl.IoControlCode != openuwf_driver::IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES
        || !is_global_protection_frozen()
    {
        io_skip_current_irp_stack_location(irp);
        let status = IofCallDriver(ext.lower_device, irp);
        release_remove_lock(ext, irp);
        return status;
    }

    let in_len = ioctl.InputBufferLength as usize;
    let sys_buf = (*irp).AssociatedIrp.SystemBuffer as *const u8;
    let input_opt = if in_len > 0 && !sys_buf.is_null() {
        // SAFETY: `METHOD_BUFFERED` / `SystemBuffer` holds `in_len` valid bytes while IRP is active.
        Some(core::slice::from_raw_parts(sys_buf, in_len))
    } else {
        None
    };

    let action = {
        let _guard = KmMutexGuard::acquire(addr_of_mut!(ext.mutex));
        ext.ext.state = ProtectionState::Frozen;
        dispatch_volume_device_control(&mut ext.ext, ioctl.IoControlCode, input_opt)
    };

    let status = match action {
        DispatchAction::Complete {
            status,
            information,
        } => complete_irp(irp, status as NTSTATUS, information),
        DispatchAction::PassThrough => {
            io_skip_current_irp_stack_location(irp);
            IofCallDriver(ext.lower_device, irp)
        }
    };
    release_remove_lock(ext, irp);
    status
}

/// Dispatches `IRP_MJ_POWER` arriving at a Volume FiDO, blocking hibernation while frozen.
///
/// # Safety
/// - Safe at any IRQL up to `DISPATCH_LEVEL`; reads lockless `G_GLOBAL_FROZEN` state mirror.
#[allow(unsafe_code)]
pub unsafe fn handle_volume_power(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    let ext_ptr = (*device_object).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    let ext = &mut *ext_ptr;

    let rem_status = IoAcquireRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        b"openuwf_pwr\0".as_ptr() as *const i8,
        0,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    if rem_status < 0 {
        return complete_irp(irp, rem_status, 0);
    }

    let stack = current_stack_location(irp);
    let mut completion: Option<(NTSTATUS, usize)> = None;
    if !stack.is_null() {
        let minor = (*stack).MinorFunction;
        let power = (*stack).Parameters.Power;
        let sys_state = power.State.SystemState as u32;
        if power.Type == wdk_sys::_POWER_STATE_TYPE::SystemPowerState {
            let mut snapshot_vol = VolumeFilterExtension::new(ext.ext.volume_index, null_mut());
            snapshot_vol.state = if is_global_protection_frozen() {
                ProtectionState::Frozen
            } else {
                ProtectionState::Thawed
            };
            if let DispatchAction::Complete {
                status,
                information,
            } = dispatch_volume_power(&snapshot_vol, minor, sys_state)
            {
                completion = Some((status as NTSTATUS, information));
            }
        }
    }

    let status = if let Some((complete_status, information)) = completion {
        complete_irp(irp, complete_status, information)
    } else {
        io_skip_current_irp_stack_location(irp);
        IofCallDriver(ext.lower_device, irp)
    };
    release_remove_lock(ext, irp);
    status
}

/// Dispatches `IRP_MJ_PNP` arriving at a Volume FiDO, handling `IRP_MN_REMOVE_DEVICE` cleanly.
///
/// # Safety
/// - Invoked by PnP Manager at `PASSIVE_LEVEL` for attached Volume FiDOs.
#[allow(unsafe_code)]
pub unsafe fn handle_volume_pnp(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    let ext_ptr = (*device_object).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    let ext = &mut *ext_ptr;

    let rem_status = IoAcquireRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        b"openuwf_pnp\0".as_ptr() as *const i8,
        0,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    if rem_status < 0 {
        return complete_irp(irp, rem_status, 0);
    }

    let stack = current_stack_location(irp);
    let minor = if stack.is_null() {
        0xFF
    } else {
        (*stack).MinorFunction
    };

    if minor as u32 == IRP_MN_REMOVE_DEVICE {
        (*irp).IoStatus.__bindgen_anon_1.Status = STATUS_SUCCESS;
        io_skip_current_irp_stack_location(irp);
        let status = IofCallDriver(ext.lower_device, irp);

        // SAFETY: Waits for every in-flight IRP and worker referencing `ext` before detaching/freeing.
        IoReleaseRemoveLockAndWaitEx(
            addr_of_mut!(ext.remove_lock),
            irp as *mut c_void,
            size_of::<IO_REMOVE_LOCK>() as u32,
        );
        IoDetachDevice(ext.lower_device);
        core::ptr::drop_in_place(addr_of_mut!(ext.ext));
        IoDeleteDevice(device_object);
        return status;
    }

    io_skip_current_irp_stack_location(irp);
    let status = IofCallDriver(ext.lower_device, irp);
    release_remove_lock(ext, irp);
    status
}

/// Passes `CREATE` / `CLOSE` / `CLEANUP` or unknown volume IRPs down the storage stack safely.
///
/// # Safety
/// - `device_object` must point to a live `DeviceRoleTag::VolumeFilter` FiDO and `irp` must be valid.
#[allow(unsafe_code)]
pub unsafe fn handle_volume_passthrough(device_object: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    let ext_ptr = (*device_object).DeviceExtension as *mut VolumeFilterDeviceExt;
    if ext_ptr.is_null() {
        return complete_irp(irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    let ext = &mut *ext_ptr;
    let rem_status = IoAcquireRemoveLockEx(
        addr_of_mut!(ext.remove_lock),
        irp as *mut c_void,
        b"openuwf_pt\0".as_ptr() as *const i8,
        0,
        size_of::<IO_REMOVE_LOCK>() as u32,
    );
    if rem_status < 0 {
        return complete_irp(irp, rem_status, 0);
    }
    io_skip_current_irp_stack_location(irp);
    let status = IofCallDriver(ext.lower_device, irp);
    release_remove_lock(ext, irp);
    status
}
