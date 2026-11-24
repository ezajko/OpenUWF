//! Mock Executor and Exit Code Verification Tests for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use openuwf_protocol::{
    FilterStatusDto, IpcRequest, IpcResponse, OuwfError, VolumeStatusDto,
};
use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::{
    execute_command, EXIT_AUTH_FAILED, EXIT_INVALID_ARGUMENT, EXIT_IPC_UNAVAILABLE,
    EXIT_SUCCESS,
};
use openuwf_ctl::output::CliOutput;
use openuwf_ctl::transport::MockIpcTransport;

#[test]
fn test_status_command_mock_execution() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "status"]).unwrap();
    let status_dto = FilterStatusDto {
        backend_type: String::from("NativeMsUwf"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 1200,
        volumes: vec![VolumeStatusDto {
            drive_letter: 'C',
            device_path: String::from(r"\Device\HarddiskVolume2"),
            is_protected: true,
            active_exclusions_count: 1,
        }],
    };

    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Status(status_dto))]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert!(result.message.contains("FROZEN (Protected)"));
    assert_eq!(transport.recorded_requests, vec![IpcRequest::GetStatus]);
}

#[test]
fn test_status_json_output_format() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "--json", "status"]).unwrap();
    let status_dto = FilterStatusDto {
        backend_type: String::from("OpenUwfDriver"),
        is_currently_protected: false,
        is_next_boot_protected: false,
        thaw_reboots_remaining: 2,
        uptime_seconds: 500,
        volumes: Vec::new(),
    };

    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Status(status_dto))]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    let parsed: CliOutput<FilterStatusDto> =
        serde_json::from_str(&result.message).expect("JSON parsing must succeed");
    assert!(parsed.success);
    assert_eq!(parsed.exit_code, 0);
    assert_eq!(parsed.data.unwrap().backend_type, "OpenUwfDriver");
}

#[test]
fn test_auth_failure_exit_code() {
    let cli = Cli::try_parse_from(vec![
        "ouwfctl",
        "--password",
        "wrongpassword",
        "enable",
    ])
    .unwrap();

    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Error {
        code: 401,
        message: String::from("Unauthorized"),
    })]);

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_AUTH_FAILED);
}

#[test]
fn test_ipc_unavailable_exit_code() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "status"]).unwrap();
    let mut transport = MockIpcTransport::new(vec![Err(OuwfError::IpcTransport(
        "Could not connect to pipe".into(),
    ))]);

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_IPC_UNAVAILABLE);
}

#[test]
fn test_invalid_drive_argument_exit_code() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "volume", "protect", "9"]).unwrap();
    let mut transport = MockIpcTransport::new(Vec::new());

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_INVALID_ARGUMENT);
    assert!(result.message.contains("Invalid drive letter"));
}

#[test]
fn test_thaw_command_dispatches_correct_request() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "thaw", "--reboots", "4"]).unwrap();
    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Success)]);

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert_eq!(
        transport.recorded_requests,
        vec![IpcRequest::ThawForReboots { count: 4 }]
    );
}
