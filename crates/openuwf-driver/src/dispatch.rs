//! IRP Dispatch and Flow Control Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Implements IRP_MJ_READ/WRITE interception, CoW RAM redirection, and passthrough.

use crate::cache::CacheError;
use crate::device::{ControlDeviceExtension, ProtectionState, VolumeFilterExtension};
use crate::radix::{SectorLba, BLOCK_SIZE, SECTORS_PER_BLOCK, SECTOR_SIZE};
use core::sync::atomic::Ordering;
use openuwf_protocol::ioctl::*;

/// Windows `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` (used for `DeviceDsmAction_Trim` / UNMAP).
pub const IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES: u32 = 0x002D_5140;

/// Windows `DeviceDsmAction_Trim` action code (`ntddstor.h`).
pub const DEVICE_DSM_ACTION_TRIM: u32 = 1;

/// Windows `DEVICE_MANAGE_DATA_SET_ATTRIBUTES` header (`ntddstor.h`, 28 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceManageDataSetAttributes {
    pub size: u32,
    pub action: u32,
    pub flags: u32,
    pub parameter_block_offset: u32,
    pub parameter_block_length: u32,
    pub data_set_ranges_offset: u32,
    pub data_set_ranges_length: u32,
}

const _: () = assert!(core::mem::size_of::<DeviceManageDataSetAttributes>() == 28);

/// Windows `DEVICE_DATA_SET_RANGE` entry (`ntddstor.h`, 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceDataSetRange {
    pub starting_offset: i64,
    pub length_in_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<DeviceDataSetRange>() == 16);

// Windows NT Status Codes
pub const STATUS_SUCCESS: u32 = 0x00000000;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000000D;
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC0000010;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC00000BB;
pub const STATUS_DISK_FULL: u32 = 0xC000007F;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC0000023;
pub const STATUS_IO_DEVICE_ERROR: u32 = 0xC0000185;

// Windows NT Power IRP Constants
pub const IRP_MN_SET_POWER: u8 = 0x02;
pub const POWER_SYSTEM_HIBERNATE: u32 = 4;

/// Windows NT IRP Major Function Codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrpMajorFunction {
    Create = 0x00,
    Close = 0x02,
    Read = 0x03,
    Write = 0x04,
    FlushBuffers = 0x09,
    DeviceControl = 0x0E,
    Cleanup = 0x12,
    Power = 0x16,
    Pnp = 0x1B,
}

/// Evaluates whether a Power IRP should be suppressed (strictly `IRP_MN_SET_POWER` + `PowerSystemHibernate` while Frozen).
pub fn should_suppress_power_irp(
    state: ProtectionState,
    minor_function: u8,
    system_power_state: u32,
) -> bool {
    state == ProtectionState::Frozen
        && minor_function == IRP_MN_SET_POWER
        && system_power_state == POWER_SYSTEM_HIBERNATE
}

/// Dispatches `IRP_MJ_POWER` arriving at a Volume Filter Device Object (FiDO) using a shared reference.
///
/// Rejects only `IRP_MN_SET_POWER` for `PowerSystemHibernate` while `Frozen`; sleep, shutdown,
/// and query power IRPs pass through to preserve normal OS power transitions.
pub fn dispatch_volume_power(
    vol: &VolumeFilterExtension,
    minor_function: u8,
    system_power_state: u32,
) -> DispatchAction {
    if should_suppress_power_irp(vol.state, minor_function, system_power_state) {
        DispatchAction::Complete {
            status: STATUS_NOT_SUPPORTED,
            information: 0,
        }
    } else {
        DispatchAction::PassThrough
    }
}

/// The resolution action determined by the dispatch engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchAction {
    /// Skip current IRP stack location and forward down the device stack via IoCallDriver.
    PassThrough,
    /// Complete the IRP immediately with status and transferred byte count.
    Complete { status: u32, information: usize },
}

/// Safely reads a `#[repr(C)]` `Copy` struct from an arbitrarily aligned byte slice.
fn read_unaligned_struct<T: Copy>(buf: &[u8]) -> Option<T> {
    if buf.len() < core::mem::size_of::<T>() {
        return None;
    }
    // SAFETY:
    // 1. Pointer Validity: `buf` is a valid slice of at least `size_of::<T>()` bytes.
    // 2. Alignment: `read_unaligned` supports arbitrary byte alignment.
    // 3. Thread Synchronization: Immutable shared slice read.
    // 4. Memory Ownership: `T: Copy` duplicates bytes by value without aliasing.
    Some(unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const T) })
}

/// Writes an `OuwfBasicReply` to `output_buffer` if present and large enough, returning bytes written.
fn write_basic_reply(reply: &OuwfBasicReply, output_buffer: Option<&mut [u8]>) -> usize {
    if let Some(out) = output_buffer {
        let len = core::mem::size_of::<OuwfBasicReply>();
        if out.len() >= len {
            // SAFETY:
            // 1. Pointer Validity: `reply` is a valid stack reference.
            // 2. Alignment: Byte slice (`u8`) requires alignment 1.
            // 3. Thread Synchronization: Exclusive local reference to `reply`.
            // 4. Memory Ownership: Slice does not outlive `reply`.
            let slice = unsafe {
                core::slice::from_raw_parts(reply as *const OuwfBasicReply as *const u8, len)
            };
            out[..len].copy_from_slice(slice);
            return len;
        }
    }
    0
}

/// Dispatches an IRP arriving at the Control Device Object (\Device\OpenUWFControl).
pub fn dispatch_control_device(
    cdo: &mut ControlDeviceExtension,
    major_function: IrpMajorFunction,
    ioctl_code: Option<u32>,
    input_buffer: Option<&[u8]>,
    output_buffer: Option<&mut [u8]>,
) -> DispatchAction {
    match major_function {
        IrpMajorFunction::Create | IrpMajorFunction::Close | IrpMajorFunction::Cleanup => {
            DispatchAction::Complete {
                status: STATUS_SUCCESS,
                information: 0,
            }
        }
        IrpMajorFunction::DeviceControl => {
            let code = match ioctl_code {
                Some(c) => c,
                None => {
                    return DispatchAction::Complete {
                        status: STATUS_INVALID_PARAMETER,
                        information: 0,
                    }
                }
            };

            match code {
                IOCTL_OUWF_GET_STATUS => {
                    let out = match output_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfStatusReply>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let status = cdo.get_status();
                    // SAFETY:
                    // 1. Pointer Validity: `out` has sufficient size checked above.
                    // 2. Alignment: Cast to byte slice for direct copy.
                    // 3. Thread Synchronization: CDO is locked during dispatch.
                    // 4. Memory Ownership: User-mode buffered I/O buffer.
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            &status as *const OuwfStatusReply as *const u8,
                            core::mem::size_of::<OuwfStatusReply>(),
                        )
                    };
                    out[..slice.len()].copy_from_slice(slice);
                    DispatchAction::Complete {
                        status: STATUS_SUCCESS,
                        information: slice.len(),
                    }
                }
                IOCTL_OUWF_GET_OVERLAY_STATS => {
                    let out = match output_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfOverlayStatsReply>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let stats = cdo.get_overlay_stats();
                    // SAFETY:
                    // 1. Pointer Validity: `stats` is a live stack-allocated `OuwfOverlayStatsReply`.
                    // 2. Alignment: Byte slice (`u8`) requires alignment 1.
                    // 3. Thread Synchronization: Shared borrow of local `stats`.
                    // 4. Memory Ownership: Slice does not outlive `stats` before copying into `out`.
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            &stats as *const OuwfOverlayStatsReply as *const u8,
                            core::mem::size_of::<OuwfOverlayStatsReply>(),
                        )
                    };
                    out[..slice.len()].copy_from_slice(slice);
                    DispatchAction::Complete {
                        status: STATUS_SUCCESS,
                        information: slice.len(),
                    }
                }
                IOCTL_OUWF_SET_NEXT_STATE => {
                    let Some(req) = input_buffer.and_then(read_unaligned_struct::<OuwfSetStateReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_set_state(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_SET_OVERLAY_CONFIG => {
                    let Some(req) =
                        input_buffer.and_then(read_unaligned_struct::<OuwfOverlayConfigReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_overlay_config(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_SET_ANTITAMPER => {
                    let Some(req) =
                        input_buffer.and_then(read_unaligned_struct::<OuwfAntiTamperReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_anti_tamper(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_SET_SWAP_EXTENTS => {
                    let Some(req) =
                        input_buffer.and_then(read_unaligned_struct::<OuwfSwapConfigReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_swap_config(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT => {
                    let Some(req) = input_buffer.and_then(read_unaligned_struct::<OuwfExtentReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_add_passthrough_extent(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_COMMIT_EXTENTS => {
                    let Some(req) = input_buffer.and_then(read_unaligned_struct::<OuwfExtentReq>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.handle_commit_extents(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                IOCTL_OUWF_READ_SUPERBLOCK => {
                    let out = match output_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfBootSuperblock>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    if let Some(sb) = cdo.get_superblock() {
                        // SAFETY:
                        // 1. Pointer Validity: `sb` is a live stack-allocated `OuwfBootSuperblock`.
                        // 2. Alignment: Byte slice (`u8`) requires alignment 1.
                        // 3. Thread Synchronization: Shared borrow of local `sb`.
                        // 4. Memory Ownership: Slice does not outlive `sb` before copying into `out`.
                        let slice = unsafe {
                            core::slice::from_raw_parts(
                                &sb as *const OuwfBootSuperblock as *const u8,
                                core::mem::size_of::<OuwfBootSuperblock>(),
                            )
                        };
                        out[..slice.len()].copy_from_slice(slice);
                        DispatchAction::Complete {
                            status: STATUS_SUCCESS,
                            information: slice.len(),
                        }
                    } else {
                        DispatchAction::Complete {
                            status: STATUS_INVALID_DEVICE_REQUEST,
                            information: 0,
                        }
                    }
                }
                IOCTL_OUWF_WRITE_SUPERBLOCK => {
                    let Some(req) =
                        input_buffer.and_then(read_unaligned_struct::<OuwfBootSuperblock>)
                    else {
                        return DispatchAction::Complete {
                            status: STATUS_BUFFER_TOO_SMALL,
                            information: 0,
                        };
                    };
                    let reply = cdo.update_superblock(&req);
                    let written = write_basic_reply(&reply, output_buffer);
                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: written,
                    }
                }
                _ => DispatchAction::Complete {
                    status: STATUS_INVALID_DEVICE_REQUEST,
                    information: 0,
                },
            }
        }
        _ => DispatchAction::Complete {
            status: STATUS_INVALID_DEVICE_REQUEST,
            information: 0,
        },
    }
}

/// Dispatches an IRP arriving at a Volume Filter Device Object (FiDO), with optional IOCTL code.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_volume_filter_with_ioctl<F, W, R>(
    vol: &mut VolumeFilterExtension,
    major_function: IrpMajorFunction,
    ioctl_code: Option<u32>,
    starting_lba: SectorLba,
    sector_count: u64,
    buffer: &mut [u8],
    base_fetcher: F,
    disk_writer: W,
    disk_reader: R,
) -> DispatchAction
where
    F: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
{
    if major_function == IrpMajorFunction::DeviceControl {
        return match ioctl_code {
            Some(code) => dispatch_volume_device_control(vol, code, Some(buffer)),
            None => DispatchAction::PassThrough,
        };
    }
    dispatch_volume_filter(
        vol,
        major_function,
        starting_lba,
        sector_count,
        buffer,
        base_fetcher,
        disk_writer,
        disk_reader,
    )
}

/// Dispatches an IRP arriving at a Volume Filter Device Object (FiDO).
#[allow(clippy::too_many_arguments)]
pub fn dispatch_volume_filter<F, W, R>(
    vol: &mut VolumeFilterExtension,
    major_function: IrpMajorFunction,
    starting_lba: SectorLba,
    sector_count: u64,
    buffer: &mut [u8],
    base_fetcher: F,
    disk_writer: W,
    mut disk_reader: R,
) -> DispatchAction
where
    F: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    W: FnMut(u64, &[u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
{
    match major_function {
        IrpMajorFunction::FlushBuffers => DispatchAction::PassThrough,
        // Parameterless dispatch does not carry MinorFunction / SystemState; WDM callers must
        // route IRP_MJ_POWER through `dispatch_volume_power` so only Hibernation is blocked.
        IrpMajorFunction::Power => DispatchAction::PassThrough,
        IrpMajorFunction::Write => {
            vol.total_write_ops += 1;

            if vol.state == ProtectionState::Thawed
                || vol.is_passthrough_range(starting_lba.0, sector_count)
            {
                return DispatchAction::PassThrough;
            }

            if sector_count == 0 {
                return DispatchAction::Complete {
                    status: STATUS_INVALID_PARAMETER,
                    information: 0,
                };
            }
            let extents = crate::radix::calculate_block_extents(starting_lba, sector_count);
            if extents.is_empty() {
                return DispatchAction::Complete {
                    status: STATUS_INVALID_PARAMETER,
                    information: 0,
                };
            }
            let total_bytes: usize = extents.iter().map(|e| e.length).sum();
            if buffer.len() < total_bytes {
                return DispatchAction::Complete {
                    status: STATUS_BUFFER_TOO_SMALL,
                    information: 0,
                };
            }

            // Redirect write to hybrid RAM/Disk overlay (CoW)
            match vol.overlay_cache.write_sectors(
                starting_lba,
                sector_count,
                buffer,
                base_fetcher,
                disk_writer,
                &mut disk_reader,
            ) {
                Ok(()) => {
                    vol.redirected_write_ops += 1;
                    DispatchAction::Complete {
                        status: STATUS_SUCCESS,
                        information: total_bytes,
                    }
                }
                Err(CacheError::BufferTooSmall { .. }) => DispatchAction::Complete {
                    status: STATUS_BUFFER_TOO_SMALL,
                    information: 0,
                },
                Err(CacheError::CapacityExceeded { .. }) => {
                    // Fail-safe guard: reject writes with STATUS_DISK_FULL when overlay is exhausted
                    DispatchAction::Complete {
                        status: STATUS_DISK_FULL,
                        information: 0,
                    }
                }
                Err(_) => DispatchAction::Complete {
                    status: STATUS_INVALID_PARAMETER,
                    information: 0,
                },
            }
        }
        IrpMajorFunction::Read => dispatch_volume_read(
            vol,
            starting_lba,
            sector_count,
            buffer,
            base_fetcher,
            disk_reader,
        ),
        _ => DispatchAction::PassThrough,
    }
}

/// Dispatches `IRP_MJ_READ` using a shared `&VolumeFilterExtension` reference.
///
/// Uses the lockless `DirtyRegionBitmap` fast-path and concurrent shared shard locks,
/// enabling multi-threaded read scaling without `&mut VolumeFilterExtension`.
pub fn dispatch_volume_read<F, R>(
    vol: &VolumeFilterExtension,
    starting_lba: SectorLba,
    sector_count: u64,
    buffer: &mut [u8],
    mut base_fetcher: F,
    mut disk_reader: R,
) -> DispatchAction
where
    F: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
    R: FnMut(u64, &mut [u8; BLOCK_SIZE]) -> Result<(), CacheError>,
{
    vol.total_read_ops.fetch_add(1, Ordering::Relaxed);

    if vol.state == ProtectionState::Thawed
        || vol.is_passthrough_range(starting_lba.0, sector_count)
        || sector_count == 0
    {
        return DispatchAction::PassThrough;
    }

    let extents = crate::radix::calculate_block_extents(starting_lba, sector_count);
    if extents.is_empty() {
        return DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        };
    }
    let total_bytes: usize = extents.iter().map(|e| e.length).sum();
    if buffer.len() < total_bytes {
        return DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0,
        };
    }

    // Lockless fast-path: if no coarse region in the read span was ever dirtied,
    // pass straight through without acquiring any ShardedOverlayMap spinlock.
    if let (Some(first), Some(last)) = (extents.first(), extents.last()) {
        if vol
            .overlay_cache
            .is_block_range_clean(first.block_index, last.block_index)
        {
            return DispatchAction::PassThrough;
        }
    }

    let mut any_hit = false;
    let mut missed = alloc::vec::Vec::new();
    let mut block_buf = [0u8; BLOCK_SIZE];

    for (idx, ext) in extents.iter().enumerate() {
        match vol
            .overlay_cache
            .read_block(ext.block_index, &mut block_buf, &mut disk_reader)
        {
            Ok(crate::cache::CacheLookup::HitRam)
            | Ok(crate::cache::CacheLookup::HitDisk { .. }) => {
                any_hit = true;
                buffer[ext.buffer_offset..ext.buffer_offset + ext.length]
                    .copy_from_slice(&block_buf[ext.block_offset..ext.block_offset + ext.length]);
            }
            Ok(crate::cache::CacheLookup::Miss) => {
                missed.push(idx);
            }
            Err(_) => {
                return DispatchAction::Complete {
                    status: STATUS_IO_DEVICE_ERROR,
                    information: 0,
                };
            }
        }
    }

    if !any_hit {
        return DispatchAction::PassThrough;
    }

    for idx in missed {
        let ext = &extents[idx];
        if base_fetcher(ext.block_index, &mut block_buf).is_err() {
            return DispatchAction::Complete {
                status: STATUS_IO_DEVICE_ERROR,
                information: 0,
            };
        }
        buffer[ext.buffer_offset..ext.buffer_offset + ext.length]
            .copy_from_slice(&block_buf[ext.block_offset..ext.block_offset + ext.length]);
    }

    DispatchAction::Complete {
        status: STATUS_SUCCESS,
        information: total_bytes,
    }
}

/// Dispatches `IRP_MJ_DEVICE_CONTROL` arriving at a Volume Filter Device Object (FiDO).
///
/// Intercepts `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` (`DEVICE_DSM_ACTION_TRIM`) so
/// TRIM/UNMAP requests reclaim overlay blocks on `Frozen` volumes instead of discarding
/// physical disk sectors.
pub fn dispatch_volume_device_control(
    vol: &mut VolumeFilterExtension,
    ioctl_code: u32,
    input_buffer: Option<&[u8]>,
) -> DispatchAction {
    if vol.state == ProtectionState::Thawed
        || ioctl_code != IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES
    {
        return DispatchAction::PassThrough;
    }

    let Some(buf) = input_buffer else {
        return DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0,
        };
    };
    let Some(hdr) = read_unaligned_struct::<DeviceManageDataSetAttributes>(buf) else {
        return DispatchAction::Complete {
            status: STATUS_BUFFER_TOO_SMALL,
            information: 0,
        };
    };
    if hdr.action != DEVICE_DSM_ACTION_TRIM {
        return DispatchAction::PassThrough;
    }

    let range_size = core::mem::size_of::<DeviceDataSetRange>();
    let offset = hdr.data_set_ranges_offset as usize;
    let length = hdr.data_set_ranges_length as usize;
    let Some(end) = offset.checked_add(length) else {
        return DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        };
    };
    if length == 0 || !length.is_multiple_of(range_size) || end > buf.len() {
        return DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        };
    }

    let range_count = length / range_size;
    let mut parsed_ranges = alloc::vec::Vec::with_capacity(range_count);
    for idx in 0..range_count {
        let start = offset + idx * range_size;
        let Some(range) =
            read_unaligned_struct::<DeviceDataSetRange>(&buf[start..start + range_size])
        else {
            return DispatchAction::Complete {
                status: STATUS_INVALID_PARAMETER,
                information: 0,
            };
        };
        if range.starting_offset < 0 || range.length_in_bytes == 0 {
            return DispatchAction::Complete {
                status: STATUS_INVALID_PARAMETER,
                information: 0,
            };
        }
        let start_byte = range.starting_offset as u64;
        if start_byte.checked_add(range.length_in_bytes).is_none() {
            return DispatchAction::Complete {
                status: STATUS_INVALID_PARAMETER,
                information: 0,
            };
        }
        parsed_ranges.push(range);
    }

    let mut all_passthrough = true;
    for range in &parsed_ranges {
        let start_byte = range.starting_offset as u64;
        let end_byte = start_byte + range.length_in_bytes;
        let start_lba = start_byte / (SECTOR_SIZE as u64);
        let end_lba = end_byte.div_ceil(SECTOR_SIZE as u64);
        let sector_count = end_lba.saturating_sub(start_lba);
        if sector_count > 0 && vol.is_passthrough_range(start_lba, sector_count) {
            continue;
        }
        all_passthrough = false;
        let first_full_block = start_byte.div_ceil(BLOCK_SIZE as u64);
        let end_full_block = end_byte / (BLOCK_SIZE as u64);
        if first_full_block < end_full_block {
            vol.overlay_cache
                .reclaim_block_range(first_full_block, end_full_block);
        }
    }

    if all_passthrough {
        DispatchAction::PassThrough
    } else {
        DispatchAction::Complete {
            status: STATUS_SUCCESS,
            information: 0,
        }
    }
}

/// Handles `TRIM` / `UNMAP` (`DeviceDsmAction_Trim`) requests on a filtered volume (Spec 11).
///
/// Uses inward 4 KB rounding so sub-4KB or unaligned TRIM ranges never wipe untrimmed
/// sectors in boundary dirty blocks, and completes locally while `Frozen`.
pub fn dispatch_volume_trim(
    vol: &mut VolumeFilterExtension,
    starting_lba: SectorLba,
    sector_count: u64,
) -> DispatchAction {
    if vol.state == ProtectionState::Thawed
        || vol.is_passthrough_range(starting_lba.0, sector_count)
    {
        return DispatchAction::PassThrough;
    }
    let Some(end_lba) = starting_lba.0.checked_add(sector_count) else {
        return DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        };
    };
    if sector_count == 0 {
        return DispatchAction::Complete {
            status: STATUS_INVALID_PARAMETER,
            information: 0,
        };
    }

    let start_block = starting_lba.0.div_ceil(SECTORS_PER_BLOCK);
    let end_block = end_lba / SECTORS_PER_BLOCK;
    if start_block < end_block {
        vol.overlay_cache
            .reclaim_block_range(start_block, end_block);
    }

    DispatchAction::Complete {
        status: STATUS_SUCCESS,
        information: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cdo_dispatch_get_status() {
        let mut cdo = ControlDeviceExtension::new();
        let mut out_buf = [0u8; 128];

        let action = dispatch_control_device(
            &mut cdo,
            IrpMajorFunction::DeviceControl,
            Some(IOCTL_OUWF_GET_STATUS),
            None,
            Some(&mut out_buf),
        );

        match action {
            DispatchAction::Complete {
                status,
                information,
            } => {
                assert_eq!(status, STATUS_SUCCESS);
                assert_eq!(information, 64);
                let reply = read_unaligned_struct::<OuwfStatusReply>(&out_buf).unwrap();
                assert_eq!(reply.magic, OUWF_PROTOCOL_MAGIC);
                assert_eq!(reply.is_active, 1);
            }
            _ => panic!("expected Complete"),
        }
    }

    #[test]
    fn test_volume_filter_dispatch_write_redirection_and_exhaustion() {
        let mut vol = VolumeFilterExtension::new(2, core::ptr::null_mut());
        // Set small overlay limit: 4096 bytes (1 block), 0 bytes tier 2
        vol.overlay_cache = crate::cache::OverlayCache::new(4096, 0, 80, 92);

        let mut write_buf1 = [0xEEu8; 4096];
        let mut write_buf2 = [0xEEu8; 4096];

        // 1. Write block 0 (8 sectors) -> Success
        let action1 = dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(0),
            8,
            &mut write_buf1,
            |_idx, _buf| Ok(()),
            |_lba, _buf| Ok(()),
            |_lba, _buf| Ok(()),
        );
        assert_eq!(
            action1,
            DispatchAction::Complete {
                status: STATUS_SUCCESS,
                information: 4096,
            }
        );
        assert_eq!(vol.redirected_write_ops, 1);

        // 2. Write block 1 (8 sectors) -> Exceeds 4096 byte capacity -> STATUS_DISK_FULL
        let action2 = dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Write,
            SectorLba(8),
            8,
            &mut write_buf2,
            |_idx, _buf| Ok(()),
            |_lba, _buf| Ok(()),
            |_lba, _buf| Ok(()),
        );
        assert_eq!(
            action2,
            DispatchAction::Complete {
                status: STATUS_DISK_FULL,
                information: 0,
            }
        );
    }

    #[test]
    fn test_volume_filter_dispatch_read_hit_and_miss() {
        let mut vol = VolumeFilterExtension::new(2, core::ptr::null_mut());
        let data = [0x55u8; 4096];
        vol.overlay_cache
            .write_block(10, &data, |_lba, _buf| Ok(()))
            .unwrap();

        let mut read_buf = [0u8; 4096];

        // Read hit
        let action_hit = dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Read,
            SectorLba(80), // 80 / 8 = block 10
            8,
            &mut read_buf,
            |_idx, _buf| Ok(()),
            |_lba, _buf| Ok(()),
            |_lba, _buf| Ok(()),
        );
        assert_eq!(
            action_hit,
            DispatchAction::Complete {
                status: STATUS_SUCCESS,
                information: 4096,
            }
        );
        assert_eq!(read_buf, data);

        // Read miss (block 20 = sector 160)
        let action_miss = dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Read,
            SectorLba(160),
            8,
            &mut read_buf,
            |_idx, _buf| Ok(()),
            |_lba, _buf| Ok(()),
            |_lba, _buf| Ok(()),
        );
        assert_eq!(action_miss, DispatchAction::PassThrough);
    }

    #[test]
    fn test_volume_filter_power_irp_hibernation_interception() {
        let mut vol = VolumeFilterExtension::new(2, core::ptr::null_mut());
        vol.freeze();

        assert_eq!(
            dispatch_volume_power(&vol, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE),
            DispatchAction::Complete {
                status: STATUS_NOT_SUPPORTED,
                information: 0,
            }
        );
        // S3 sleep and S5 shutdown must pass through while Frozen
        assert_eq!(
            dispatch_volume_power(&vol, IRP_MN_SET_POWER, 3),
            DispatchAction::PassThrough
        );
        assert_eq!(
            dispatch_volume_power(&vol, IRP_MN_SET_POWER, 6),
            DispatchAction::PassThrough
        );
    }
}
