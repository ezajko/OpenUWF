//! Deterministic PRNG Property Tests for Boot Superblock Tampering
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::ioctl::OuwfBootSuperblock;

#[test]
fn test_fuzz_superblock_bitflips_fail_crc_and_refuse_transition() {
    let mut state: u64 = 0x517C_C1B7_2722_0A95;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for _ in 0..500 {
        let mut sb = OuwfBootSuperblock {
            thaw_reboots_remaining: ((next_u64() % 10) + 1) as u32,
            is_active: 0,
            ..Default::default()
        };
        sb.update_checksum();
        assert!(sb.is_valid());

        let byte_idx = (next_u64() as usize) % 64;
        let bit_mask = 1u8 << ((next_u64() % 8) as u8);
        match byte_idx % 6 {
            0 => sb.magic ^= u64::from(bit_mask),
            1 => sb.version ^= u32::from(bit_mask),
            2 => sb.generation ^= u32::from(bit_mask),
            3 => sb.thaw_reboots_remaining ^= u32::from(bit_mask),
            4 => sb.tier1_max_bytes ^= u64::from(bit_mask),
            _ => sb.checksum_crc32 ^= u32::from(bit_mask),
        }
        assert!(!sb.is_valid());
        let saved_crc = sb.checksum_crc32;
        assert!(!sb.transition_reboot());
        assert_eq!(sb.checksum_crc32, saved_crc);
    }
}
