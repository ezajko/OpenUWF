#![no_main]

use libfuzzer_sys::fuzz_target;
use openuwf_protocol::ioctl::OuwfBootSuperblock;

fuzz_target!(|data: &[u8]| {
    if data.len() >= core::mem::size_of::<OuwfBootSuperblock>() {
        // SAFETY: Copy-by-value from arbitrary fuzz bytes with unaligned read.
        let mut sb = unsafe {
            core::ptr::read_unaligned(data.as_ptr() as *const OuwfBootSuperblock)
        };
        let _ = sb.is_valid();
        let _ = sb.transition_reboot();
    }
});
