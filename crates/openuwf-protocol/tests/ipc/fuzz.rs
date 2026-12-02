//! Deterministic PRNG Property Tests for IPC Header & Payload Decoding
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::ipc::{decode_header, decode_payload, IpcRequest, IpcResponse};

#[test]
fn test_fuzz_ipc_header_and_payload_no_panic() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    for i in 0..1000usize {
        let mut hdr_bytes = [0u8; 16];
        for chunk in hdr_bytes.chunks_mut(8) {
            let v = next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        if i % 4 == 0 {
            hdr_bytes[0..4].copy_from_slice(b"OUWF");
            hdr_bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        }
        if let Ok(hdr) = decode_header(&hdr_bytes) {
            let len = (next_u64() as usize) % 256;
            let mut payload = vec![0u8; len];
            for b in &mut payload {
                *b = next_u64() as u8;
            }
            let _ = decode_payload::<IpcRequest>(&hdr, &payload);
            let _ = decode_payload::<IpcResponse>(&hdr, &payload);
        }
    }
}
