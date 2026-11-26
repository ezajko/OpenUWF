#![no_main]

use libfuzzer_sys::fuzz_target;
use openuwf_protocol::ipc::{IpcHeader, IpcRequest, IpcResponse};

fuzz_target!(|data: &[u8]| {
    let _ = IpcHeader::from_bytes(data);
    let _ = IpcRequest::from_framed_bytes(data);
    let _ = IpcResponse::from_framed_bytes(data);
});
