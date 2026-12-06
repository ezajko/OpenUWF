//! Volume Filter and Control Device Object state management
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

extern crate alloc;

use crate::cache::{CacheError, OverlayCache};
use crate::radix::{BLOCK_SIZE, SECTORS_PER_BLOCK};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use openuwf_protocol::ioctl::{
    OuwfAntiTamperReq, OuwfBasicReply, OuwfBootSuperblock, OuwfExtentReq, OuwfOverlayConfigReq,
    OuwfOverlayStatsReply, OuwfSetStateReq, OuwfStatusReply, OuwfSwapConfigReq,
    OUWF_PROTOCOL_MAGIC, OUWF_PROTOCOL_VERSION,
};

/// Dual-slot 4 KB ping-pong boot superblock slot identifier (Spec 06 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockSlot {
    SlotA,
    SlotB,
}

/// Active boot superblock recovered from 4 KB A/B ping-pong slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbSuperblockSelection {
    pub active_slot: SuperblockSlot,
    pub superblock: OuwfBootSuperblock,
}

/// Decodes and CRC32-validates an `OuwfBootSuperblock` stored at offset 0 of a 4 KB slot block.
pub fn decode_superblock_block(block: &[u8]) -> Option<OuwfBootSuperblock> {
    if block.len() < core::mem::size_of::<OuwfBootSuperblock>() {
        return None;
    }
    // SAFETY:
    // 1. Pointer Validity: `block` has length >= `size_of::<OuwfBootSuperblock>()`.
    // 2. Alignment: `read_unaligned` safely loads `#[repr(C)]` `Copy` struct from any byte alignment.
    // 3. Thread Synchronization: Shared immutable slice read.
    // 4. Memory Ownership: Value is copied by value before returning.
    let sb = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const OuwfBootSuperblock) };
    sb.is_valid().then_some(sb)
}

/// Selects the authoritative active superblock between 4 KB Slot A and Slot B,
/// breaking ties by highest valid `generation` and tolerating single-slot corruption.
pub fn select_active_ab_superblock(
    slot_a_block: &[u8],
    slot_b_block: &[u8],
) -> Option<AbSuperblockSelection> {
    let a = decode_superblock_block(slot_a_block);
    let b = decode_superblock_block(slot_b_block);
    match (a, b) {
        (Some(sa), Some(sb)) => {
            if sb.generation > sa.generation {
                Some(AbSuperblockSelection {
                    active_slot: SuperblockSlot::SlotB,
                    superblock: sb,
                })
            } else {
                Some(AbSuperblockSelection {
                    active_slot: SuperblockSlot::SlotA,
                    superblock: sa,
                })
            }
        }
        (Some(sa), None) => Some(AbSuperblockSelection {
            active_slot: SuperblockSlot::SlotA,
            superblock: sa,
        }),
        (None, Some(sb)) => Some(AbSuperblockSelection {
            active_slot: SuperblockSlot::SlotB,
            superblock: sb,
        }),
        (None, None) => None,
    }
}

/// Encodes a validated `OuwfBootSuperblock` into a zero-padded 4 KB block targeted at the
/// alternate ping-pong slot so power loss during write preserves the previously valid slot.
pub fn encode_next_ab_superblock(
    current_slot: Option<SuperblockSlot>,
    sb: &OuwfBootSuperblock,
) -> Option<(SuperblockSlot, [u8; BLOCK_SIZE])> {
    if !sb.is_valid() {
        return None;
    }
    let next_slot = match current_slot {
        Some(SuperblockSlot::SlotA) => SuperblockSlot::SlotB,
        Some(SuperblockSlot::SlotB) | None => SuperblockSlot::SlotA,
    };
    let mut block = [0u8; BLOCK_SIZE];
    let sb_len = core::mem::size_of::<OuwfBootSuperblock>();
    // SAFETY:
    // 1. Pointer Validity: `sb` is a valid shared reference of `sb_len` bytes (`<= BLOCK_SIZE`).
    // 2. Alignment: Byte slice (`u8`) requires alignment 1.
    // 3. Thread Synchronization: Shared borrow of immutable local `sb`.
    // 4. Memory Ownership: Slice does not outlive `sb` before copying into `block`.
    let bytes = unsafe {
        core::slice::from_raw_parts(sb as *const OuwfBootSuperblock as *const u8, sb_len)
    };
    block[..sb_len].copy_from_slice(bytes);
    Some((next_slot, block))
}

/// Physical sector range registered to bypass CoW overlay redirection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassthroughExtent {
    pub starting_lba: u64,
    pub sector_count: u64,
    pub flags: u32,
}

/// Protection state of a filtered volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionState {
    Thawed,
    Frozen,
}

/// Filter Device Object (FiDO) Device Extension context.
pub struct VolumeFilterExtension {
    pub volume_index: u32,
    pub state: ProtectionState,
    pub next_boot_protected: bool,
    pub thaw_reboots_remaining: u32,
    pub overlay_cache: OverlayCache,
    pub boot_superblock: Option<OuwfBootSuperblock>,
    pub active_superblock_slot: Option<SuperblockSlot>,
    pub total_read_ops: AtomicU64,
    pub total_write_ops: u64,
    pub redirected_write_ops: u64,
    pub passthrough_extents: Vec<PassthroughExtent>,
    pub lower_device_object: *mut core::ffi::c_void,
}

// SAFETY:
// 1. Pointer Validity: `lower_device_object` is a kernel `PDEVICE_OBJECT` valid while FiDO is attached.
// 2. Alignment: Standard Rust struct alignment; FFI pointer is only dereferenced in WDM dispatch.
// 3. Thread Synchronization: `VolumeFilterExtension` is guarded by kernel device/shard locks.
// 4. Memory Ownership: Owned by the WDM device extension until `IRP_MN_REMOVE_DEVICE`.
unsafe impl Send for VolumeFilterExtension {}
// SAFETY:
// 1. Pointer Validity: `lower_device_object` is invariant across attached IRPs.
// 2. Alignment: Standard Rust struct alignment.
// 3. Thread Synchronization: Concurrent access is synchronized by shard `EX_SPIN_LOCK` / device locks.
// 4. Memory Ownership: Owned by the WDM device extension until `IRP_MN_REMOVE_DEVICE`.
unsafe impl Sync for VolumeFilterExtension {}

impl VolumeFilterExtension {
    pub fn new(volume_index: u32, lower_device_object: *mut core::ffi::c_void) -> Self {
        Self {
            volume_index,
            state: ProtectionState::Frozen,
            next_boot_protected: true,
            thaw_reboots_remaining: 0,
            overlay_cache: OverlayCache::default(),
            boot_superblock: None,
            active_superblock_slot: None,
            total_read_ops: AtomicU64::new(0),
            total_write_ops: 0,
            redirected_write_ops: 0,
            passthrough_extents: Vec::new(),
            lower_device_object,
        }
    }

    pub fn add_passthrough_extent(
        &mut self,
        starting_lba: u64,
        sector_count: u64,
        flags: u32,
    ) -> bool {
        if sector_count == 0 || starting_lba.checked_add(sector_count).is_none() {
            return false;
        }
        if self
            .passthrough_extents
            .iter()
            .any(|e| e.starting_lba == starting_lba && e.sector_count == sector_count)
        {
            return true;
        }
        self.passthrough_extents.push(PassthroughExtent {
            starting_lba,
            sector_count,
            flags,
        });
        true
    }

    pub fn is_passthrough_range(&self, starting_lba: u64, sector_count: u64) -> bool {
        if sector_count == 0 {
            return false;
        }
        let Some(end) = starting_lba.checked_add(sector_count) else {
            return false;
        };
        self.passthrough_extents.iter().any(|ext| {
            let ext_end = ext.starting_lba.saturating_add(ext.sector_count);
            starting_lba >= ext.starting_lba && end <= ext_end
        })
    }

    pub fn freeze(&mut self) {
        self.state = ProtectionState::Frozen;
    }

    pub fn thaw(&mut self, reboots: u32) {
        self.state = ProtectionState::Thawed;
        self.thaw_reboots_remaining = reboots;
        self.overlay_cache.rollback();
    }

    pub fn configure_overlay(&mut self, config: &OuwfOverlayConfigReq) {
        self.overlay_cache.configure(config);
    }

    pub fn configure_swap(&mut self, config: &OuwfSwapConfigReq) {
        self.overlay_cache.configure_swap(config);
    }

    pub fn load_superblock(&mut self, sb: OuwfBootSuperblock) {
        if sb.is_valid() {
            self.state = if sb.is_active != 0 {
                ProtectionState::Frozen
            } else {
                ProtectionState::Thawed
            };
            self.thaw_reboots_remaining = sb.thaw_reboots_remaining;
            self.next_boot_protected = sb.is_active != 0 || sb.thaw_reboots_remaining == 1;
            self.boot_superblock = Some(sb);
        }
    }

    /// Recovers and applies the highest-generation valid slot from 4 KB A/B ping-pong buffers.
    pub fn load_ab_superblocks(&mut self, slot_a_block: &[u8], slot_b_block: &[u8]) -> bool {
        let Some(selected) = select_active_ab_superblock(slot_a_block, slot_b_block) else {
            return false;
        };
        self.load_superblock(selected.superblock);
        self.active_superblock_slot = Some(selected.active_slot);
        true
    }

    /// Encodes the current `boot_superblock` into the alternate 4 KB slot and advances `active_superblock_slot`.
    pub fn prepare_next_ab_superblock(&mut self) -> Option<(SuperblockSlot, [u8; BLOCK_SIZE])> {
        let sb = self.boot_superblock.as_ref()?;
        let (next_slot, block) = encode_next_ab_superblock(self.active_superblock_slot, sb)?;
        self.active_superblock_slot = Some(next_slot);
        Some((next_slot, block))
    }

    pub fn transition_boot(&mut self) -> bool {
        if let Some(ref mut sb) = self.boot_superblock {
            let armed = sb.transition_reboot();
            self.state = if armed {
                ProtectionState::Frozen
            } else {
                ProtectionState::Thawed
            };
            self.thaw_reboots_remaining = sb.thaw_reboots_remaining;
            self.next_boot_protected = armed;
            armed
        } else {
            self.freeze();
            true
        }
    }

    pub fn rollback(&mut self) {
        self.overlay_cache.rollback();
    }
}

/// Control Device Object (CDO) Device Extension context.
pub struct ControlDeviceExtension {
    pub is_active: bool,
    pub next_boot_active: bool,
    pub thaw_reboots_remaining: u32,
    pub anti_tamper_enabled: bool,
    pub protected_service_pid: u32,
    pub uptime_seconds: u64,
    pub volumes: Vec<VolumeFilterExtension>,
}

impl Default for ControlDeviceExtension {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlDeviceExtension {
    pub fn new() -> Self {
        Self {
            is_active: true,
            next_boot_active: true,
            thaw_reboots_remaining: 0,
            anti_tamper_enabled: false,
            protected_service_pid: 0,
            uptime_seconds: 0,
            volumes: Vec::new(),
        }
    }

    pub fn register_volume(&mut self, volume: VolumeFilterExtension) {
        self.volumes.push(volume);
    }

    pub fn get_status(&self) -> OuwfStatusReply {
        let mut total_reads = 0;
        let mut total_writes = 0;
        let mut redirected_writes = 0;
        let mut volume_mask = 0u32;

        for vol in &self.volumes {
            total_reads += vol.total_read_ops.load(Ordering::Relaxed);
            total_writes += vol.total_write_ops;
            redirected_writes += vol.redirected_write_ops;
            if vol.state == ProtectionState::Frozen && vol.volume_index < 32 {
                volume_mask |= 1 << vol.volume_index;
            }
        }

        OuwfStatusReply {
            magic: OUWF_PROTOCOL_MAGIC,
            protocol_version: OUWF_PROTOCOL_VERSION,
            is_active: if self.is_active { 1 } else { 0 },
            next_boot_active: if self.next_boot_active { 1 } else { 0 },
            thaw_reboots_remaining: self.thaw_reboots_remaining,
            protected_volume_mask: volume_mask,
            uptime_seconds: self.uptime_seconds,
            total_read_ops: total_reads,
            total_write_ops: total_writes,
            redirected_write_ops: redirected_writes,
            _reserved: 0,
        }
    }

    pub fn get_overlay_stats(&self) -> OuwfOverlayStatsReply {
        if let Some(first_vol) = self.volumes.first() {
            first_vol.overlay_cache.stats(1)
        } else {
            OuwfOverlayStatsReply::default()
        }
    }

    pub fn handle_set_state(&mut self, req: &OuwfSetStateReq) -> OuwfBasicReply {
        if req.magic != OUWF_PROTOCOL_MAGIC {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D, // STATUS_INVALID_PARAMETER
                message_id: 1,
                _padding: 0,
            };
        }

        self.next_boot_active = req.enable_protection != 0;
        self.thaw_reboots_remaining = req.thaw_reboots_count;

        if req.immediate != 0 {
            self.is_active = self.next_boot_active;
            for vol in &mut self.volumes {
                if self.is_active {
                    vol.freeze();
                } else {
                    vol.thaw(req.thaw_reboots_count);
                }
            }
        }

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0, // STATUS_SUCCESS
            message_id: 0,
            _padding: 0,
        }
    }

    pub fn handle_overlay_config(&mut self, req: &OuwfOverlayConfigReq) -> OuwfBasicReply {
        if req.magic != OUWF_PROTOCOL_MAGIC {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D, // STATUS_INVALID_PARAMETER
                message_id: 1,
                _padding: 0,
            };
        }

        for vol in &mut self.volumes {
            vol.configure_overlay(req);
        }

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }

    pub fn handle_anti_tamper(&mut self, req: &OuwfAntiTamperReq) -> OuwfBasicReply {
        if req.magic != OUWF_PROTOCOL_MAGIC {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        }

        self.anti_tamper_enabled = req.enable_anti_tamper != 0;
        self.protected_service_pid = req.protect_service_pid;

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }

    pub fn handle_swap_config(&mut self, req: &OuwfSwapConfigReq) -> OuwfBasicReply {
        if req.magic != OUWF_PROTOCOL_MAGIC {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        }

        for vol in &mut self.volumes {
            vol.configure_swap(req);
        }

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }

    pub fn handle_add_passthrough_extent(&mut self, req: &OuwfExtentReq) -> OuwfBasicReply {
        if req.magic != OUWF_PROTOCOL_MAGIC
            || req.sector_count == 0
            || req.starting_lba.checked_add(req.sector_count).is_none()
        {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D, // STATUS_INVALID_PARAMETER
                message_id: 1,
                _padding: 0,
            };
        }

        let Some(vol) = self
            .volumes
            .iter_mut()
            .find(|v| v.volume_index == req.volume_index)
        else {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        };

        if !vol.add_passthrough_extent(req.starting_lba, req.sector_count, req.flags) {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        }

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }

    pub fn handle_commit_extents_with<W, R>(
        &mut self,
        req: &OuwfExtentReq,
        base_writer: W,
        swap_reader: R,
    ) -> OuwfBasicReply
    where
        W: FnMut(u64, &[u8; crate::radix::BLOCK_SIZE]) -> Result<(), CacheError>,
        R: FnMut(u64, &mut [u8; crate::radix::BLOCK_SIZE]) -> Result<(), CacheError>,
    {
        if req.magic != OUWF_PROTOCOL_MAGIC || req.sector_count == 0 {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        }
        let Some(end_lba) = req.starting_lba.checked_add(req.sector_count) else {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        };

        let Some(vol) = self
            .volumes
            .iter_mut()
            .find(|v| v.volume_index == req.volume_index)
        else {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        };

        let start_block = req.starting_lba / SECTORS_PER_BLOCK;
        let end_block = end_lba.div_ceil(SECTORS_PER_BLOCK);
        match vol
            .overlay_cache
            .commit_block_range(start_block, end_block, base_writer, swap_reader)
        {
            Ok(committed) => OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0,
                message_id: committed as u32,
                _padding: 0,
            },
            Err(_) => OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC0000185, // STATUS_IO_DEVICE_ERROR
                message_id: 1,
                _padding: 0,
            },
        }
    }

    pub fn handle_commit_extents(&mut self, req: &OuwfExtentReq) -> OuwfBasicReply {
        self.handle_commit_extents_with(req, |_, _| Ok(()), |_, _| Ok(()))
    }

    pub fn get_superblock(&self) -> Option<OuwfBootSuperblock> {
        self.volumes.first().and_then(|v| v.boot_superblock)
    }

    pub fn update_superblock(&mut self, sb: &OuwfBootSuperblock) -> OuwfBasicReply {
        if !sb.is_valid() {
            return OuwfBasicReply {
                magic: OUWF_PROTOCOL_MAGIC,
                status_code: 0xC000000D,
                message_id: 1,
                _padding: 0,
            };
        }

        self.is_active = sb.is_active != 0;
        self.thaw_reboots_remaining = sb.thaw_reboots_remaining;
        self.next_boot_active = sb.is_active != 0 || sb.thaw_reboots_remaining == 1;

        for vol in &mut self.volumes {
            vol.load_superblock(*sb);
        }

        OuwfBasicReply {
            magic: OUWF_PROTOCOL_MAGIC,
            status_code: 0,
            message_id: 0,
            _padding: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_control_device_lifecycle_and_ioctl_dispatch() {
        let mut cdo = ControlDeviceExtension::new();
        let vol = VolumeFilterExtension::new(2, core::ptr::null_mut()); // Partition C: = 2
        cdo.register_volume(vol);

        let initial_status = cdo.get_status();
        assert_eq!(initial_status.is_active, 1);
        assert_eq!(initial_status.protected_volume_mask, 1 << 2);

        // Immediate thaw
        let thaw_req = OuwfSetStateReq {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_protection: 0,
            thaw_reboots_count: 2,
            immediate: 1,
        };
        let reply = cdo.handle_set_state(&thaw_req);
        assert_eq!(reply.status_code, 0);

        let thawed_status = cdo.get_status();
        assert_eq!(thawed_status.is_active, 0);
        assert_eq!(thawed_status.protected_volume_mask, 0);
        assert_eq!(thawed_status.thaw_reboots_remaining, 2);

        // Anti-tamper enable
        let anti_tamper_req = OuwfAntiTamperReq {
            magic: OUWF_PROTOCOL_MAGIC,
            enable_anti_tamper: 1,
            protect_service_pid: 1234,
            _padding: 0,
        };
        let at_reply = cdo.handle_anti_tamper(&anti_tamper_req);
        assert_eq!(at_reply.status_code, 0);
        assert!(cdo.anti_tamper_enabled);
        assert_eq!(cdo.protected_service_pid, 1234);
    }
}
