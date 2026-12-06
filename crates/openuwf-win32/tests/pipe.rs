//! Host & Windows-Native Contract Tests for `openuwf-win32` Named Pipe & SDDL Shims
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use openuwf_protocol::{ConfigError, OuwfError, ServiceConfig};
#[cfg(not(windows))]
use openuwf_win32::STATUS_NOT_SUPPORTED;
use openuwf_win32::{
    NamedPipeClientConfig, NamedPipeServerConfig, Win32NamedPipeClient, Win32NamedPipeListener,
    DEFAULT_ADMIN_PIPE_PATH, DEFAULT_ADMIN_PIPE_SDDL, DEFAULT_PIPE_BUFFER_BYTES,
    DEFAULT_PIPE_CONNECT_RETRY_MS, DEFAULT_PIPE_MAX_INSTANCES, DEFAULT_PIPE_TIMEOUT_MS,
    DEFAULT_TELEMETRY_PIPE_PATH, DEFAULT_TELEMETRY_PIPE_SDDL, MAX_PIPE_INSTANCES,
};

#[test]
fn test_named_pipe_server_config_defaults_endpoints_and_validation() {
    let admin = NamedPipeServerConfig::admin_default();
    assert_eq!(admin.pipe_path, DEFAULT_ADMIN_PIPE_PATH);
    assert_eq!(admin.sddl, DEFAULT_ADMIN_PIPE_SDDL);
    assert_eq!(admin.max_instances, DEFAULT_PIPE_MAX_INSTANCES);
    assert_eq!(admin.out_buffer_bytes, DEFAULT_PIPE_BUFFER_BYTES);
    assert_eq!(admin.in_buffer_bytes, DEFAULT_PIPE_BUFFER_BYTES);
    assert_eq!(admin.default_timeout_ms, DEFAULT_PIPE_TIMEOUT_MS);
    assert!(admin.reject_remote_clients);
    assert!(admin.validate().is_ok());

    let telemetry = NamedPipeServerConfig::telemetry_default();
    assert_eq!(telemetry.pipe_path, DEFAULT_TELEMETRY_PIPE_PATH);
    assert_eq!(telemetry.sddl, DEFAULT_TELEMETRY_PIPE_SDDL);
    assert!(telemetry.validate().is_ok());

    let svc = ServiceConfig {
        max_concurrent_ipc_clients: 32,
        ..ServiceConfig::default()
    };
    let svc_admin = NamedPipeServerConfig::for_endpoint(&svc, true).unwrap();
    assert_eq!(svc_admin.pipe_path, svc.pipe_name);
    assert_eq!(svc_admin.sddl, DEFAULT_ADMIN_PIPE_SDDL);
    assert_eq!(svc_admin.max_instances, 32);

    let svc_tele = NamedPipeServerConfig::for_endpoint(&svc, false).unwrap();
    assert_eq!(svc_tele.pipe_path, svc.telemetry_pipe_name);
    assert_eq!(svc_tele.sddl, DEFAULT_TELEMETRY_PIPE_SDDL);

    // Invalid paths, SDDL, max_instances, buffers, and timeout
    let bad_prefix = NamedPipeServerConfig {
        pipe_path: String::from(r"C:\pipe\bad"),
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(bad_prefix.validate().is_err());

    let empty_suffix = NamedPipeServerConfig {
        pipe_path: String::from(r"\\.\pipe\   "),
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(empty_suffix.validate().is_err());

    let nul_sddl = NamedPipeServerConfig {
        sddl: String::from("D:(A;;GA;;;SY)\0"),
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(nul_sddl.validate().is_err());

    let zero_inst = NamedPipeServerConfig {
        max_instances: 0,
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(zero_inst.validate().is_err());

    let over_inst = NamedPipeServerConfig {
        max_instances: MAX_PIPE_INSTANCES + 1,
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(over_inst.validate().is_err());

    let zero_buf = NamedPipeServerConfig {
        in_buffer_bytes: 0,
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(zero_buf.validate().is_err());

    let zero_timeout = NamedPipeServerConfig {
        default_timeout_ms: 0,
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(zero_timeout.validate().is_err());
}

#[test]
fn test_named_pipe_client_config_defaults_and_validation() {
    let cfg = NamedPipeClientConfig::default();
    assert_eq!(cfg.pipe_path, DEFAULT_ADMIN_PIPE_PATH);
    assert_eq!(cfg.timeout_ms, DEFAULT_PIPE_TIMEOUT_MS);
    assert_eq!(cfg.retry_backoff_ms, DEFAULT_PIPE_CONNECT_RETRY_MS);
    assert!(cfg.validate().is_ok());

    let bad_prefix = NamedPipeClientConfig {
        pipe_path: String::from(r"\\.\OpenUWFControl"),
        ..NamedPipeClientConfig::default()
    };
    assert!(bad_prefix.validate().is_err());

    let zero_timeout = NamedPipeClientConfig {
        timeout_ms: 0,
        ..NamedPipeClientConfig::default()
    };
    assert!(zero_timeout.validate().is_err());

    let zero_retry = NamedPipeClientConfig {
        retry_backoff_ms: 0,
        ..NamedPipeClientConfig::default()
    };
    assert!(zero_retry.validate().is_err());
}

#[test]
fn test_win32_named_pipe_rejects_invalid_configs_before_os_calls() {
    let bad_server = NamedPipeServerConfig {
        pipe_path: String::from("invalid-pipe"),
        ..NamedPipeServerConfig::admin_default()
    };
    assert!(matches!(
        Win32NamedPipeListener::new(bad_server),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));

    let bad_client = NamedPipeClientConfig {
        pipe_path: String::from("\\\\.\\pipe\\bad\0name"),
        ..NamedPipeClientConfig::default()
    };
    assert!(matches!(
        Win32NamedPipeClient::connect(&bad_client),
        Err(OuwfError::Config(ConfigError::InvalidValue(_)))
    ));
}

#[cfg(not(windows))]
#[test]
fn test_win32_named_pipe_non_windows_returns_not_supported() {
    let listener = Win32NamedPipeListener::new(NamedPipeServerConfig::admin_default()).unwrap();
    let server_err = listener.create_instance().unwrap_err();
    assert_eq!(
        server_err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );

    let client_err = Win32NamedPipeClient::connect(&NamedPipeClientConfig::default()).unwrap_err();
    assert_eq!(
        client_err,
        OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        }
    );
}

#[cfg(windows)]
#[test]
fn test_win32_named_pipe_windows_loopback_echo_and_impersonation() {
    use std::io::{Read, Write};
    use std::thread;

    let pipe_path = format!(r"\\.\pipe\OpenUWF_Win32_Test_{}", std::process::id());
    let server_cfg = NamedPipeServerConfig {
        pipe_path: pipe_path.clone(),
        max_instances: 2,
        ..NamedPipeServerConfig::telemetry_default()
    };
    let listener = Win32NamedPipeListener::new(server_cfg).unwrap();
    let instance = listener.create_instance().unwrap();

    let srv = thread::spawn(move || {
        let mut conn = instance.accept().unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).unwrap();
        // Win32 ImpersonateNamedPipeClient requires at least one completed ReadFile on the pipe.
        let _is_admin = conn.is_client_elevated_admin().unwrap();
        conn.write_all(&buf).unwrap();
        conn.flush().unwrap();
    });

    let client_cfg = NamedPipeClientConfig {
        pipe_path,
        timeout_ms: 5_000,
        retry_backoff_ms: 25,
    };
    let mut client = Win32NamedPipeClient::connect(&client_cfg).unwrap();
    client.write_all(b"OUWF").unwrap();
    client.flush().unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"OUWF");

    srv.join().unwrap();
}
