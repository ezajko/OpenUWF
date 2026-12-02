#![no_main]

use libfuzzer_sys::fuzz_target;
use openuwf_service::parse_subject_cn_from_cert_der;

fuzz_target!(|data: &[u8]| {
    let _ = parse_subject_cn_from_cert_der(data);
});
