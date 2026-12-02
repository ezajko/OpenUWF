//! Canonical Postcard & IPC Header Golden-Vector Parity Tests
//!
//! Guards wire-level ABI compatibility between `ouwfctl`, `openuwf-ui`, and `openuwf-service`.
//! Author: Ernedin Zajko <ezajko@root.ba>

use core::mem::{align_of, offset_of, size_of};

use openuwf_protocol::ipc::{
    decode_header, decode_payload, encode_frame, IpcHeader, IpcMessageType, IpcRequest,
    IpcResponse, OUWF_IPC_FRAME_HEADER_SIZE, OUWF_IPC_MAGIC, OUWF_IPC_VERSION,
};

#[test]
fn test_ipc_header_c_abi_layout() {
    assert_eq!(size_of::<IpcHeader>(), OUWF_IPC_FRAME_HEADER_SIZE);
    assert_eq!(size_of::<IpcHeader>(), 16);
    assert_eq!(align_of::<IpcHeader>(), 4);
    assert_eq!(offset_of!(IpcHeader, magic), 0);
    assert_eq!(offset_of!(IpcHeader, version), 4);
    assert_eq!(offset_of!(IpcHeader, message_type), 6);
    assert_eq!(offset_of!(IpcHeader, payload_len), 8);
    assert_eq!(offset_of!(IpcHeader, sequence_id), 12);
    assert_eq!(OUWF_IPC_MAGIC, [0x4F, 0x55, 0x57, 0x46]);
    assert_eq!(OUWF_IPC_VERSION, 1);
}

#[test]
fn test_ipc_request_golden_byte_vectors() {
    // 1. IpcRequest::RequestAuthChallenge (variant 0), seq = 42 (0x2A)
    let auth_chal_golden: [u8; 17] = [
        0x4F, 0x55, 0x57, 0x46, // magic "OUWF"
        0x01, 0x00, // version = 1 (LE)
        0x03, 0x00, // IpcMessageType::Request = 3 (LE)
        0x01, 0x00, 0x00, 0x00, // payload_len = 1 (LE)
        0x2A, 0x00, 0x00, 0x00, // sequence_id = 42 (LE)
        0x00, // Postcard enum variant 0
    ];
    let encoded_chal = encode_frame(
        IpcMessageType::Request,
        42,
        &IpcRequest::RequestAuthChallenge,
    )
    .unwrap();
    assert_eq!(encoded_chal.as_slice(), &auth_chal_golden);
    let hdr = decode_header(auth_chal_golden[..16].try_into().unwrap()).unwrap();
    let decoded: IpcRequest = decode_payload(&hdr, &auth_chal_golden[16..]).unwrap();
    assert_eq!(decoded, IpcRequest::RequestAuthChallenge);

    // 2. IpcRequest::GetStatus (variant 2), seq = 1
    let get_status_golden: [u8; 17] = [
        0x4F, 0x55, 0x57, 0x46, 0x01, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x02,
    ];
    let encoded_status = encode_frame(IpcMessageType::Request, 1, &IpcRequest::GetStatus).unwrap();
    assert_eq!(encoded_status.as_slice(), &get_status_golden);

    // 3. IpcRequest::SetProtection { enable: true, immediate: false } (variant 4), seq = 7
    let set_prot_golden: [u8; 19] = [
        0x4F, 0x55, 0x57, 0x46, 0x01, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00,
        0x00, 0x04, 0x01, 0x00,
    ];
    let req_set_prot = IpcRequest::SetProtection {
        enable: true,
        immediate: false,
    };
    let encoded_set_prot = encode_frame(IpcMessageType::Request, 7, &req_set_prot).unwrap();
    assert_eq!(encoded_set_prot.as_slice(), &set_prot_golden);
    let hdr_sp = decode_header(set_prot_golden[..16].try_into().unwrap()).unwrap();
    let decoded_sp: IpcRequest = decode_payload(&hdr_sp, &set_prot_golden[16..]).unwrap();
    assert_eq!(decoded_sp, req_set_prot);

    // 4. IpcRequest::ThawForReboots { count: 300 } (variant 5, varint u32 300 -> 0xAC, 0x02), seq = 9
    let thaw_golden: [u8; 19] = [
        0x4F, 0x55, 0x57, 0x46, 0x01, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
        0x00, 0x05, 0xAC, 0x02,
    ];
    let encoded_thaw = encode_frame(
        IpcMessageType::Request,
        9,
        &IpcRequest::ThawForReboots { count: 300 },
    )
    .unwrap();
    assert_eq!(encoded_thaw.as_slice(), &thaw_golden);
}

#[test]
fn test_ipc_response_golden_byte_vectors() {
    // 1. IpcResponse::Success (variant 0), seq = 10
    let ok_golden: [u8; 17] = [
        0x4F, 0x55, 0x57, 0x46, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00,
        0x00, 0x00,
    ];
    let encoded_ok = encode_frame(IpcMessageType::Response, 10, &IpcResponse::Success).unwrap();
    assert_eq!(encoded_ok.as_slice(), &ok_golden);
    let hdr_ok = decode_header(ok_golden[..16].try_into().unwrap()).unwrap();
    let decoded_ok: IpcResponse = decode_payload(&hdr_ok, &ok_golden[16..]).unwrap();
    assert_eq!(decoded_ok, IpcResponse::Success);

    // 2. IpcResponse::Error { code: 5, message: "Denied" } (variant 7), seq = 11
    let err_golden: [u8; 25] = [
        0x4F, 0x55, 0x57, 0x46, // magic "OUWF"
        0x01, 0x00, // version = 1 (LE)
        0x04, 0x00, // IpcMessageType::Response = 4 (LE)
        0x09, 0x00, 0x00, 0x00, // payload_len = 9 (LE)
        0x0B, 0x00, 0x00, 0x00, // sequence_id = 11 (LE)
        0x07, // Postcard enum variant 7 (Error)
        0x05, // code = 5
        0x06, b'D', b'e', b'n', b'i', b'e', b'd', // len=6 + "Denied"
    ];
    let err_resp = IpcResponse::Error {
        code: 5,
        message: String::from("Denied"),
    };
    let encoded_err = encode_frame(IpcMessageType::Response, 11, &err_resp).unwrap();
    assert_eq!(encoded_err.as_slice(), &err_golden);
    let hdr_err = decode_header(err_golden[..16].try_into().unwrap()).unwrap();
    let decoded_err: IpcResponse = decode_payload(&hdr_err, &err_golden[16..]).unwrap();
    assert_eq!(decoded_err, err_resp);
}
