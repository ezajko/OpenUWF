//! IRP Dispatch and Flow Control Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Implements IRP_MJ_READ/WRITE interception, CoW RAM redirection, and passthrough.

use crate::cache::CacheError;
use crate::device::{ControlDeviceExtension, ProtectionState, VolumeFilterExtension};
use crate::radix::{SectorLba, BLOCK_SIZE};
use openuwf_protocol::ioctl::*;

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

/// The resolution action determined by the dispatch engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchAction {
    /// Skip current IRP stack location and forward down the device stack via IoCallDriver.
    PassThrough,
    /// Complete the IRP immediately with status and transferred byte count.
    Complete { status: u32, information: usize },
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
                    let in_buf = match input_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfSetStateReq>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let req = unsafe { &*(in_buf.as_ptr() as *const OuwfSetStateReq) };
                    let reply = cdo.handle_set_state(req);

                    if let Some(out) = output_buffer {
                        if out.len() >= core::mem::size_of::<OuwfBasicReply>() {
                            let slice = unsafe {
                                core::slice::from_raw_parts(
                                    &reply as *const OuwfBasicReply as *const u8,
                                    core::mem::size_of::<OuwfBasicReply>(),
                                )
                            };
                            out[..slice.len()].copy_from_slice(slice);
                        }
                    }

                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: core::mem::size_of::<OuwfBasicReply>(),
                    }
                }
                IOCTL_OUWF_SET_OVERLAY_CONFIG => {
                    let in_buf = match input_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfOverlayConfigReq>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let req = unsafe { &*(in_buf.as_ptr() as *const OuwfOverlayConfigReq) };
                    let reply = cdo.handle_overlay_config(req);

                    if let Some(out) = output_buffer {
                        if out.len() >= core::mem::size_of::<OuwfBasicReply>() {
                            let slice = unsafe {
                                core::slice::from_raw_parts(
                                    &reply as *const OuwfBasicReply as *const u8,
                                    core::mem::size_of::<OuwfBasicReply>(),
                                )
                            };
                            out[..slice.len()].copy_from_slice(slice);
                        }
                    }

                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: core::mem::size_of::<OuwfBasicReply>(),
                    }
                }
                IOCTL_OUWF_SET_ANTITAMPER => {
                    let in_buf = match input_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfAntiTamperReq>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let req = unsafe { &*(in_buf.as_ptr() as *const OuwfAntiTamperReq) };
                    let reply = cdo.handle_anti_tamper(req);

                    if let Some(out) = output_buffer {
                        if out.len() >= core::mem::size_of::<OuwfBasicReply>() {
                            let slice = unsafe {
                                core::slice::from_raw_parts(
                                    &reply as *const OuwfBasicReply as *const u8,
                                    core::mem::size_of::<OuwfBasicReply>(),
                                )
                            };
                            out[..slice.len()].copy_from_slice(slice);
                        }
                    }

                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: core::mem::size_of::<OuwfBasicReply>(),
                    }
                }
                IOCTL_OUWF_SET_SWAP_EXTENTS => {
                    let in_buf = match input_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfSwapConfigReq>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let req = unsafe { &*(in_buf.as_ptr() as *const OuwfSwapConfigReq) };
                    let reply = cdo.handle_swap_config(req);

                    if let Some(out) = output_buffer {
                        if out.len() >= core::mem::size_of::<OuwfBasicReply>() {
                            let slice = unsafe {
                                core::slice::from_raw_parts(
                                    &reply as *const OuwfBasicReply as *const u8,
                                    core::mem::size_of::<OuwfBasicReply>(),
                                )
                            };
                            out[..slice.len()].copy_from_slice(slice);
                        }
                    }

                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: core::mem::size_of::<OuwfBasicReply>(),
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
                    let in_buf = match input_buffer {
                        Some(b) if b.len() >= core::mem::size_of::<OuwfBootSuperblock>() => b,
                        _ => {
                            return DispatchAction::Complete {
                                status: STATUS_BUFFER_TOO_SMALL,
                                information: 0,
                            }
                        }
                    };
                    let req = unsafe { &*(in_buf.as_ptr() as *const OuwfBootSuperblock) };
                    let reply = cdo.update_superblock(req);

                    if let Some(out) = output_buffer {
                        if out.len() >= core::mem::size_of::<OuwfBasicReply>() {
                            let slice = unsafe {
                                core::slice::from_raw_parts(
                                    &reply as *const OuwfBasicReply as *const u8,
                                    core::mem::size_of::<OuwfBasicReply>(),
                                )
                            };
                            out[..slice.len()].copy_from_slice(slice);
                        }
                    }

                    DispatchAction::Complete {
                        status: reply.status_code,
                        information: core::mem::size_of::<OuwfBasicReply>(),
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

/// Dispatches an IRP arriving at a Volume Filter Device Object (FiDO).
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
        IrpMajorFunction::Power => {
            if should_suppress_power_irp(vol.state, IRP_MN_SET_POWER, POWER_SYSTEM_HIBERNATE) {
                DispatchAction::Complete {
                    status: STATUS_NOT_SUPPORTED,
                    information: 0,
                }
            } else {
                DispatchAction::PassThrough
            }
        }
        IrpMajorFunction::Write => {
            vol.total_write_ops += 1;

            if vol.state == ProtectionState::Thawed {
                return DispatchAction::PassThrough;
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
                        information: buffer.len(),
                    }
                }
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
        IrpMajorFunction::Read => {
            vol.total_read_ops += 1;

            if vol.state == ProtectionState::Thawed {
                return DispatchAction::PassThrough;
            }

            // If reading a single aligned 4 KB block and it hits in cache, complete directly
            if sector_count == 8
                && starting_lba.sector_offset_in_block() == 0
                && buffer.len() >= BLOCK_SIZE
            {
                let block_idx = starting_lba.to_block_index();
                let mut block_buf = [0u8; BLOCK_SIZE];
                match vol
                    .overlay_cache
                    .read_block(block_idx, &mut block_buf, disk_reader)
                {
                    Ok(crate::cache::CacheLookup::HitRam)
                    | Ok(crate::cache::CacheLookup::HitDisk { .. }) => {
                        buffer[..BLOCK_SIZE].copy_from_slice(&block_buf);
                        DispatchAction::Complete {
                            status: STATUS_SUCCESS,
                            information: BLOCK_SIZE,
                        }
                    }
                    Ok(crate::cache::CacheLookup::Miss) => DispatchAction::PassThrough,
                    Err(_) => DispatchAction::Complete {
                        status: STATUS_IO_DEVICE_ERROR,
                        information: 0,
                    },
                }
            } else {
                // Multi-block or unaligned reads fall back to pass-through with completion merge
                DispatchAction::PassThrough
            }
        }
        _ => DispatchAction::PassThrough,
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
                let reply = unsafe { &*(out_buf.as_ptr() as *const OuwfStatusReply) };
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

        let mut dummy_buf = [0u8; 512];
        let action = dispatch_volume_filter(
            &mut vol,
            IrpMajorFunction::Power,
            SectorLba(0),
            1,
            &mut dummy_buf,
            |_i, _b| Ok(()),
            |_l, _b| Ok(()),
            |_l, _b| Ok(()),
        );

        assert_eq!(
            action,
            DispatchAction::Complete {
                status: STATUS_NOT_SUPPORTED,
                information: 0,
            }
        );
    }
}
