//! Process-Level Binary Tests for `ouwfctl`
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{Cursor, Write};
use std::process::{Command, Stdio};

use openuwf_ctl::executor::{read_password_from_reader, EXIT_INVALID_ARGUMENT};
use openuwf_protocol::DEFAULT_MAX_PASSWORD_STDIN_BYTES;

fn run_ouwfctl_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ouwfctl"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn ouwfctl binary");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
        // Dropping stdin closes the write end cleanly (EOF).
    }

    child
        .wait_with_output()
        .expect("failed waiting for ouwfctl")
}

#[test]
fn test_ouwfctl_binary_help_version_and_invalid_cli_flags() {
    let help = Command::new(env!("CARGO_BIN_EXE_ouwfctl"))
        .arg("--help")
        .output()
        .expect("run ouwfctl --help");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("ouwfctl"));
    assert!(help_stdout.contains("--password-stdin"));
    assert!(help_stdout.contains("status"));
    assert!(help_stdout.contains("fleet"));

    let version = Command::new(env!("CARGO_BIN_EXE_ouwfctl"))
        .arg("--version")
        .output()
        .expect("run ouwfctl --version");
    assert!(version.status.success());
    let ver_stdout = String::from_utf8_lossy(&version.stdout);
    assert!(ver_stdout.starts_with("ouwfctl "));

    let bad_arg = Command::new(env!("CARGO_BIN_EXE_ouwfctl"))
        .arg("--nonexistent-flag")
        .output()
        .expect("run ouwfctl invalid flag");
    assert!(!bad_arg.status.success());
    assert_eq!(bad_arg.status.code(), Some(2));
}

#[test]
fn test_ouwfctl_binary_password_stdin_eof_and_overlong_rejected() {
    // 1. Immediate EOF (0 bytes) on --password-stdin fails with EXIT_INVALID_ARGUMENT (4).
    let eof_out = run_ouwfctl_with_stdin(&["--password-stdin", "--json", "enable"], b"");
    assert_eq!(eof_out.status.code(), Some(EXIT_INVALID_ARGUMENT));
    let eof_json: serde_json::Value =
        serde_json::from_slice(&eof_out.stdout).expect("valid JSON error on stdout");
    assert_eq!(eof_json["exit_code"], EXIT_INVALID_ARGUMENT);
    assert!(eof_json["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("Empty passphrase"));

    // 2. CRLF-only stdin fails with EXIT_INVALID_ARGUMENT (4).
    let empty_line_out = run_ouwfctl_with_stdin(&["--password-stdin", "--json", "enable"], b"\r\n");
    assert_eq!(empty_line_out.status.code(), Some(EXIT_INVALID_ARGUMENT));

    // 3. Overlong stdin (> DEFAULT_MAX_PASSWORD_STDIN_BYTES) is rejected cleanly without OOM/hang.
    let overlong = vec![b'A'; DEFAULT_MAX_PASSWORD_STDIN_BYTES + 128];
    let overlong_out = run_ouwfctl_with_stdin(&["--password-stdin", "--json", "enable"], &overlong);
    assert_eq!(overlong_out.status.code(), Some(EXIT_INVALID_ARGUMENT));
    let overlong_json: serde_json::Value =
        serde_json::from_slice(&overlong_out.stdout).expect("valid JSON error on stdout");
    assert!(overlong_json["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("exceeds maximum length"));

    // 4. Direct reader contract check at exact boundary and invalid UTF-8.
    let exact = format!("{}\r\n", "x".repeat(DEFAULT_MAX_PASSWORD_STDIN_BYTES));
    let mut cur_ok = Cursor::new(exact.as_bytes());
    let read_ok = read_password_from_reader(&mut cur_ok, DEFAULT_MAX_PASSWORD_STDIN_BYTES).unwrap();
    assert_eq!(read_ok.len(), DEFAULT_MAX_PASSWORD_STDIN_BYTES);

    let mut cur_bad_utf8 = Cursor::new(&[0xFFu8, 0xFE, b'\n'][..]);
    assert!(
        read_password_from_reader(&mut cur_bad_utf8, DEFAULT_MAX_PASSWORD_STDIN_BYTES).is_err()
    );
}

#[cfg(not(windows))]
#[test]
fn test_ouwfctl_binary_valid_password_stdin_reaches_ipc_transport_error() {
    use openuwf_ctl::executor::EXIT_IPC_UNAVAILABLE;

    // Valid passphrase passes stdin validation and proceeds to transport (exits IPC_UNAVAILABLE = 3 on Linux).
    let out = run_ouwfctl_with_stdin(
        &[
            "--password-stdin",
            "--json",
            "--pipe",
            "/nonexistent/openuwf_pipe",
            "enable",
        ],
        b"lab-passphrase\n",
    );
    assert_eq!(out.status.code(), Some(EXIT_IPC_UNAVAILABLE));
}
