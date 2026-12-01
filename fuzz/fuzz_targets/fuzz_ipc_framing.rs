#![no_main]

use libfuzzer_sys::fuzz_target;
use openuwf_protocol::{
    decode_header, decode_payload, IpcRequest, IpcResponse, OUWF_IPC_FRAME_HEADER_SIZE,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < OUWF_IPC_FRAME_HEADER_SIZE {
        return;
    }

    let Ok(header_buf) =
        <[u8; OUWF_IPC_FRAME_HEADER_SIZE]>::try_from(&data[..OUWF_IPC_FRAME_HEADER_SIZE])
    else {
        return;
    };

    if let Ok(header) = decode_header(&header_buf) {
        let payload = &data[OUWF_IPC_FRAME_HEADER_SIZE..];
        let _ = decode_payload::<IpcRequest>(&header, payload);
        let _ = decode_payload::<IpcResponse>(&header, payload);

        if let Some(exact) = payload.get(..header.payload_len as usize) {
            let _ = decode_payload::<IpcRequest>(&header, exact);
            let _ = decode_payload::<IpcResponse>(&header, exact);
        }
    }
});
