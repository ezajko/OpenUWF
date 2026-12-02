//! Fleet PSK-AEAD Framing, HMAC Vectors & TLS Validation Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use clap::Parser;
use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::{execute_command, EXIT_GENERAL_ERROR};
use openuwf_ctl::fleet::{
    build_and_sign_envelope, build_psk_aad, hmac_sha256, parse_psk_key, send_signed_envelope_psk,
    try_build_and_sign_envelope,
};
use openuwf_ctl::transport::MockIpcTransport;
use openuwf_protocol::RemoteFleetCommand;

#[test]
fn test_psk_key_parsing_and_hostile_framing_rejections() {
    assert!(parse_psk_key(&[0x42u8; 32]).is_ok());
    let upper_hex_nl = format!("{}\n", "AB".repeat(32));
    assert_eq!(
        parse_psk_key(upper_hex_nl.as_bytes()).unwrap(),
        [0xABu8; 32]
    );
    assert!(parse_psk_key(&[0x42u8; 31]).is_err());
    assert!(parse_psk_key(&[0x42u8; 33]).is_err());
    assert!(parse_psk_key("ZZ".repeat(32).as_bytes()).is_err());

    let psk = [0x5Au8; 32];
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"secret",
        1000,
        1,
    );

    for case in 0..4u8 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            match case {
                0 => {
                    let _ = stream.write_all(&(2_000_000u32).to_le_bytes());
                }
                1 => {
                    let _ = stream.write_all(&(100u32).to_le_bytes());
                    let _ = stream.write_all(&[1u8; 10]);
                }
                2 => {
                    let _ = stream.write_all(&(40u32).to_le_bytes());
                    let _ = stream.write_all(&[0xFFu8; 40]);
                }
                _ => {
                    let cipher = ChaCha20Poly1305::new((&psk).into());
                    let nonce = [7u8; 12];
                    let req_aad = build_psk_aad(b"OUWF-PSK-AEAD-V1-REQ", 1, "ops-1", 1000);
                    let ct = cipher
                        .encrypt(
                            Nonce::from_slice(&nonce),
                            Payload {
                                msg: br#"{"accepted":true,"message":"ok","telemetry":null}"#,
                                aad: &req_aad,
                            },
                        )
                        .unwrap();
                    let _ = stream.write_all(&((1 + 12 + ct.len()) as u32).to_le_bytes());
                    let _ = stream.write_all(&[1u8]);
                    let _ = stream.write_all(&nonce);
                    let _ = stream.write_all(&ct);
                }
            }
        });
        assert!(
            send_signed_envelope_psk(&addr.to_string(), &env, &psk, 2).is_err(),
            "hostile PSK case {case} must fail"
        );
        srv.join().unwrap();
    }

    let tmp_ca = std::env::temp_dir().join(format!("openuwf_dummy_ca_{}.pem", std::process::id()));
    let tmp_cert =
        std::env::temp_dir().join(format!("openuwf_dummy_cert_{}.pem", std::process::id()));
    std::fs::write(&tmp_ca, b"dummy").unwrap();
    std::fs::write(&tmp_cert, b"dummy").unwrap();
    let cli_bad_tls = Cli::try_parse_from([
        "ouwfctl",
        "fleet",
        "send",
        "--target",
        "127.0.0.1:8443",
        "--secret",
        "fleet-secret",
        "--action",
        "query",
        "--tls-ca",
        tmp_ca.to_str().unwrap(),
        "--tls-cert",
        tmp_cert.to_str().unwrap(),
    ])
    .unwrap();
    let mut mock = MockIpcTransport::new(vec![]);
    assert_eq!(
        execute_command(&cli_bad_tls, &mut mock).exit_code,
        EXIT_GENERAL_ERROR
    );
    let _ = std::fs::remove_file(&tmp_ca);
    let _ = std::fs::remove_file(&tmp_cert);
}

#[test]
fn test_rfc4231_hmac_sha256_vectors_empty_secret_and_psk_random_nonces() {
    let key1 = [0x0Bu8; 20];
    let msg1 = b"Hi There";
    let expected1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    let mac1: String = hmac_sha256(&key1, msg1)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(mac1, expected1);

    let key2 = b"Jefe";
    let msg2 = b"what do ya want for nothing?";
    let expected2 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    let mac2: String = hmac_sha256(key2, msg2)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(mac2, expected2);

    assert!(
        try_build_and_sign_envelope(RemoteFleetCommand::QueryTelemetry, "ops-1", b"", 1000, 1)
            .is_err()
    );

    let psk = [0x33u8; 32];
    let env = build_and_sign_envelope(
        RemoteFleetCommand::QueryTelemetry,
        "ops-1",
        b"signing-secret",
        1234,
        99,
    );
    let mut observed_nonces = Vec::new();
    for _ in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let total_len = u32::from_le_bytes(len_buf) as usize;
            let mut frame = vec![0u8; total_len];
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(frame[0], 1);
            let key_id_len = u16::from_le_bytes([frame[9], frame[10]]) as usize;
            let nonce_start = 11 + key_id_len;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&frame[nonce_start..nonce_start + 12]);
            nonce
        });
        let _ = send_signed_envelope_psk(&addr.to_string(), &env, &psk, 1);
        observed_nonces.push(srv.join().unwrap());
    }
    for i in 0..observed_nonces.len() {
        for j in (i + 1)..observed_nonces.len() {
            assert_ne!(
                observed_nonces[i], observed_nonces[j],
                "PskAead CSPRNG nonces must never repeat"
            );
        }
    }
}
