#![no_main]

use libfuzzer_sys::fuzz_target;
use openuwf_driver::radix::{calculate_block_extents, SectorLba, MAX_EXTENT_SECTORS};

fuzz_target!(|data: &[u8]| {
    if data.len() >= 16 {
        let lba = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let count = u64::from_le_bytes(data[8..16].try_into().unwrap());
        // Unbounded fuzz counts must return empty cleanly without pool/OOM aborts.
        let _ = calculate_block_extents(SectorLba(lba), count);
        // Also exercise bounded valid decomposition paths deeply.
        let _ = calculate_block_extents(SectorLba(lba), count % (MAX_EXTENT_SECTORS + 1));
    }
});
