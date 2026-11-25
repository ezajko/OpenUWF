//! Boundary & Negative Edge-Case Tests for openuwf-ctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use openuwf_ctl::cli::{Cli, Commands, FleetAction};
use openuwf_ctl::executor::{
    execute_command, EXIT_GENERAL_ERROR, EXIT_INVALID_ARGUMENT, EXIT_SUCCESS,
};
use openuwf_ctl::output::CliOutput;
use openuwf_ctl::transport::MockIpcTransport;
use openuwf_protocol::{FilterStatusDto, IpcRequest, IpcResponse};

#[test]
fn test_empty_paths_and_invalid_drive_letters_rejected() {
    for args in [
        vec!["ouwfctl", "commit", ""],
        vec!["ouwfctl", "exclude", "add", ""],
        vec!["ouwfctl", "exclude", "remove", ""],
        vec!["ouwfctl", "volume", "protect", "1"],
        vec!["ouwfctl", "volume", "unprotect", "["],
    ] {
        let cli = Cli::try_parse_from(args).unwrap();
        let mut transport = MockIpcTransport::new(Vec::new());
        let res = execute_command(&cli, &mut transport);
        assert_eq!(res.exit_code, EXIT_INVALID_ARGUMENT);
        assert!(transport.recorded_requests.is_empty());
    }
}

#[test]
fn test_json_error_output_is_valid_json() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "--json", "commit", ""]).unwrap();
    let mut transport = MockIpcTransport::new(Vec::new());
    let res = execute_command(&cli, &mut transport);

    assert_eq!(res.exit_code, EXIT_INVALID_ARGUMENT);
    let parsed: CliOutput<()> =
        serde_json::from_str(&res.message).expect("Error output under --json must be valid JSON");
    assert!(!parsed.success);
    assert_eq!(parsed.exit_code, EXIT_INVALID_ARGUMENT);
}

#[test]
fn test_fleet_status_cli_parsing_and_execution() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "fleet", "status"]).unwrap();
    match &cli.command {
        Commands::Fleet(f) => assert_eq!(f.action, FleetAction::Status),
        other => panic!("Expected Fleet command, got {:?}", other),
    }

    let status_dto = FilterStatusDto {
        backend_type: String::from("MockBackend"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 100,
        volumes: Vec::new(),
    };
    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Status(status_dto))]);
    let res = execute_command(&cli, &mut transport);
    assert_eq!(res.exit_code, EXIT_SUCCESS);
    assert_eq!(
        transport.recorded_requests,
        vec![IpcRequest::GetStatus, IpcRequest::GetOverlayTelemetry]
    );
}

#[test]
fn test_service_error_response_exit_code() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "enable"]).unwrap();
    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Error {
        code: 500,
        message: String::from("Internal failure"),
    })]);
    let res = execute_command(&cli, &mut transport);
    assert_eq!(res.exit_code, EXIT_GENERAL_ERROR);
}
