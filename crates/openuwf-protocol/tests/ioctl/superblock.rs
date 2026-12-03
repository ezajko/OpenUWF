//! Boot Superblock CRC32 & Reboot Transition Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::ioctl::{crc32_ieee, OuwfBootSuperblock};
use openuwf_protocol::*;

#[test]
fn test_boot_superblock_lifecycle_and_reboot_countdown() {
    let mut sb = OuwfBootSuperblock::default();
    assert!(sb.is_valid());
    assert_eq!(sb.magic, OUWF_SUPERBLOCK_MAGIC);
    assert_eq!(sb.version, OUWF_SUPERBLOCK_VERSION);
    assert_eq!(sb.generation, 1);
    assert_eq!(sb.is_active, 1);

    sb._reserved[10] = 0xFF;
    assert!(
        !sb.is_valid(),
        "Tampered superblock must fail CRC32 verification"
    );

    sb.update_checksum();
    assert!(sb.is_valid());

    sb.thaw_reboots_remaining = 2;
    sb.is_active = 0;
    sb.update_checksum();

    let re_armed_1 = sb.transition_reboot();
    assert!(!re_armed_1);
    assert_eq!(sb.thaw_reboots_remaining, 1);
    assert_eq!(sb.is_active, 0);
    assert_eq!(sb.generation, 2);
    assert!(sb.is_valid());

    let re_armed_2 = sb.transition_reboot();
    assert!(re_armed_2);
    assert_eq!(sb.thaw_reboots_remaining, 0);
    assert_eq!(sb.is_active, 1);
    assert_eq!(sb.generation, 3);
    assert!(sb.is_valid());

    let re_armed_3 = sb.transition_reboot();
    assert!(re_armed_3);
    assert_eq!(sb.thaw_reboots_remaining, 0);
    assert_eq!(sb.is_active, 1);
    assert_eq!(sb.generation, 3);
    assert!(sb.is_valid());
}

#[test]
fn test_superblock_corruption_and_boundary_fields() {
    let mut sb = OuwfBootSuperblock::default();
    assert!(sb.is_valid());

    sb.magic ^= 1;
    assert!(!sb.is_valid());
    sb.magic ^= 1;

    sb.version = 999;
    sb.update_checksum();
    assert!(!sb.is_valid());
    sb.version = 1;
    sb.update_checksum();

    let gen_before = sb.generation;
    assert!(sb.transition_reboot());
    assert_eq!(sb.generation, gen_before);
    assert!(sb.is_valid());
}

#[test]
fn test_superblock_corrupted_transition_and_generation_wrap() {
    let mut sb = OuwfBootSuperblock {
        thaw_reboots_remaining: 3,
        ..Default::default()
    };
    sb.update_checksum();
    sb.magic = 0xDEAD_BEEF;
    let bad_crc = sb.checksum_crc32;
    assert!(!sb.transition_reboot());
    assert_eq!(sb.checksum_crc32, bad_crc);
    assert_eq!(sb.thaw_reboots_remaining, 3);

    let mut valid_sb = OuwfBootSuperblock {
        generation: u32::MAX,
        thaw_reboots_remaining: 1,
        is_active: 0,
        ..Default::default()
    };
    valid_sb.update_checksum();
    assert!(valid_sb.transition_reboot());
    assert_eq!(valid_sb.generation, 0);
    assert_eq!(valid_sb.thaw_reboots_remaining, 0);
    assert_eq!(valid_sb.is_active, 1);
    assert!(valid_sb.is_valid());
}

#[test]
fn test_crc32_vectors_and_superblock_all_fields_tamper() {
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let mut perm_thawed = OuwfBootSuperblock {
        is_active: 0,
        thaw_reboots_remaining: 0,
        generation: 7,
        ..Default::default()
    };
    perm_thawed.update_checksum();
    assert!(!perm_thawed.transition_reboot());
    assert_eq!(perm_thawed.generation, 7);

    let mut base = OuwfBootSuperblock::default();
    base.update_checksum();
    assert!(base.is_valid());

    let mut f1 = base;
    f1.version += 1;
    assert!(!f1.is_valid());
    let mut f2 = base;
    f2.generation += 1;
    assert!(!f2.is_valid());
    let mut f3 = base;
    f3.is_active = 0;
    assert!(!f3.is_valid());
    let mut f4 = base;
    f4.thaw_reboots_remaining = 1;
    assert!(!f4.is_valid());
    let mut f5 = base;
    f5.protected_volume_mask ^= 1;
    assert!(!f5.is_valid());
    let mut f6 = base;
    f6.swap_extent_count = 1;
    assert!(!f6.is_valid());
    let mut f7 = base;
    f7.tier1_max_bytes += 4096;
    assert!(!f7.is_valid());
    let mut f8 = base;
    f8.tier2_max_bytes += 4096;
    assert!(!f8.is_valid());
    let mut f9 = base;
    f9.last_shutdown_timestamp = 12345;
    assert!(!f9.is_valid());
    let mut f10 = base;
    f10.checksum_crc32 ^= 1;
    assert!(!f10.is_valid());
}
