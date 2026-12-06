//! Boot Superblock Lifecycle & Volume Thaw/Arm State Synchronization Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_driver::{
    encode_next_ab_superblock, select_active_ab_superblock, ControlDeviceExtension,
    ProtectionState, SuperblockSlot, VolumeFilterExtension, BLOCK_SIZE,
};
use openuwf_protocol::ioctl::OuwfBootSuperblock;

fn make_sb_gen(is_active: u32, thaw_reboots_remaining: u32, generation: u32) -> OuwfBootSuperblock {
    let mut sb = OuwfBootSuperblock {
        is_active,
        thaw_reboots_remaining,
        generation,
        ..Default::default()
    };
    sb.update_checksum();
    sb
}

fn make_sb(is_active: u32, thaw_reboots_remaining: u32) -> OuwfBootSuperblock {
    make_sb_gen(is_active, thaw_reboots_remaining, 1)
}

#[test]
fn test_boot_superblock_countdown_across_reboots() {
    let mut fido = VolumeFilterExtension::new(2, core::ptr::null_mut());
    fido.load_superblock(make_sb(0, 2));
    assert_eq!(fido.state, ProtectionState::Thawed);

    let armed_1 = fido.transition_boot();
    assert!(!armed_1);
    assert_eq!(fido.state, ProtectionState::Thawed);
    assert_eq!(fido.thaw_reboots_remaining, 1);

    let armed_2 = fido.transition_boot();
    assert!(armed_2);
    assert_eq!(fido.state, ProtectionState::Frozen);
    assert_eq!(fido.thaw_reboots_remaining, 0);

    let armed_3 = fido.transition_boot();
    assert!(armed_3);
    assert_eq!(fido.state, ProtectionState::Frozen);
}

#[test]
fn test_cdo_superblock_sync_volume_index_bounds() {
    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));
    cdo.register_volume(VolumeFilterExtension::new(35, core::ptr::null_mut()));

    let reply = cdo.update_superblock(&make_sb(0, 2));
    assert_eq!(reply.status_code, 0);

    let status = cdo.get_status();
    assert_eq!(status.is_active, 0);
    assert_eq!(status.thaw_reboots_remaining, 2);
}

#[test]
fn test_update_superblock_permanent_thaw_vs_last_reboot() {
    let mut cdo = ControlDeviceExtension::new();
    cdo.register_volume(VolumeFilterExtension::new(0, core::ptr::null_mut()));

    assert_eq!(cdo.update_superblock(&make_sb(1, 0)).status_code, 0);
    assert!(cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 0)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 1)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(cdo.next_boot_active);
    assert!(cdo.volumes[0].next_boot_protected);

    assert_eq!(cdo.update_superblock(&make_sb(0, 2)).status_code, 0);
    assert!(!cdo.is_active);
    assert!(!cdo.next_boot_active);
    assert!(!cdo.volumes[0].next_boot_protected);
}

#[test]
fn test_ab_4k_superblock_ping_pong_selection_and_corruption_recovery() {
    let sb_gen1 = make_sb_gen(1, 0, 1);
    let sb_gen2 = make_sb_gen(0, 2, 2);

    let (slot_a, block_a) = encode_next_ab_superblock(None, &sb_gen1).unwrap();
    assert_eq!(slot_a, SuperblockSlot::SlotA);
    assert_eq!(block_a.len(), BLOCK_SIZE);

    let (slot_b, block_b) = encode_next_ab_superblock(Some(slot_a), &sb_gen2).unwrap();
    assert_eq!(slot_b, SuperblockSlot::SlotB);

    // 1. Both slots valid -> picks Slot B (generation 2 > 1).
    let selected = select_active_ab_superblock(&block_a, &block_b).unwrap();
    assert_eq!(selected.active_slot, SuperblockSlot::SlotB);
    assert_eq!(selected.superblock.generation, 2);
    assert_eq!(selected.superblock.thaw_reboots_remaining, 2);

    // 2. Torn write corrupts newer Slot B -> recovers cleanly to valid Slot A (generation 1).
    let mut corrupt_b = block_b;
    corrupt_b[16] ^= 0xFF;
    let recovered_a = select_active_ab_superblock(&block_a, &corrupt_b).unwrap();
    assert_eq!(recovered_a.active_slot, SuperblockSlot::SlotA);
    assert_eq!(recovered_a.superblock.generation, 1);

    // 3. Torn Slot A recovers to valid Slot B.
    let mut corrupt_a = block_a;
    corrupt_a[0] ^= 0xAA;
    let recovered_b = select_active_ab_superblock(&corrupt_a, &block_b).unwrap();
    assert_eq!(recovered_b.active_slot, SuperblockSlot::SlotB);
    assert_eq!(recovered_b.superblock.generation, 2);

    // 4. Both corrupted or undersized -> fail-closed None.
    assert!(select_active_ab_superblock(&corrupt_a, &corrupt_b).is_none());
    assert!(select_active_ab_superblock(&[0u8; 64], &corrupt_b).is_none());

    // 5. Rejects encoding unchecksummed/invalid superblock.
    let mut invalid_sb = sb_gen1;
    invalid_sb.checksum_crc32 ^= 1;
    assert!(encode_next_ab_superblock(Some(SuperblockSlot::SlotA), &invalid_sb).is_none());

    // 6. VolumeFilterExtension ping-pongs across reboots without clobbering prior slot.
    let mut fido = VolumeFilterExtension::new(0, core::ptr::null_mut());
    assert!(fido.load_ab_superblocks(&block_a, &block_b));
    assert_eq!(fido.active_superblock_slot, Some(SuperblockSlot::SlotB));
    assert_eq!(fido.state, ProtectionState::Thawed);
    assert!(!fido.transition_boot());

    let (flushed_slot, flushed_block) = fido.prepare_next_ab_superblock().unwrap();
    assert_eq!(flushed_slot, SuperblockSlot::SlotA);
    let check_reloaded = select_active_ab_superblock(&flushed_block, &block_b).unwrap();
    assert_eq!(check_reloaded.active_slot, SuperblockSlot::SlotA);
    assert_eq!(check_reloaded.superblock.generation, 3);
    assert_eq!(check_reloaded.superblock.thaw_reboots_remaining, 1);
}
