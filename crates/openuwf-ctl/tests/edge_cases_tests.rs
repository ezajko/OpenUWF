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

#[test]
fn test_preflight_failure_json_output_and_whitespace_rejections() {
    use clap::Parser;
    use openuwf_ctl::cli::Cli;
    use openuwf_ctl::executor::{execute_command, EXIT_INVALID_ARGUMENT, EXIT_OVERLAY_FULL};
    use openuwf_ctl::output::CliOutput;
    use openuwf_ctl::transport::IpcTransport;
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
    use openuwf_protocol::lockdown::{PreFlightCheckItem, PreFlightReport};
    use openuwf_protocol::OuwfError;

    struct StaticTransport<F: FnMut() -> Result<IpcResponse, OuwfError> + Send + Sync>(F);
    impl<F: FnMut() -> Result<IpcResponse, OuwfError> + Send + Sync> IpcTransport
        for StaticTransport<F>
    {
        fn transact(&mut self, _req: &IpcRequest) -> Result<IpcResponse, OuwfError> {
            (self.0)()
        }
    }

    // Whitespace-only commit / exclude paths rejected
    let cli_commit = Cli::try_parse_from(["ouwfctl", "commit", "   "]).unwrap();
    let mut t1 = StaticTransport(|| Ok(IpcResponse::Success));
    assert_eq!(
        execute_command(&cli_commit, &mut t1).exit_code,
        EXIT_INVALID_ARGUMENT
    );

    let cli_excl = Cli::try_parse_from(["ouwfctl", "exclude", "add", "   "]).unwrap();
    assert_eq!(
        execute_command(&cli_excl, &mut t1).exit_code,
        EXIT_INVALID_ARGUMENT
    );

    // PreFlightReport failure in --json mode must report success: false and exit_code: 1
    let report = PreFlightReport::new(
        "exam".into(),
        vec![PreFlightCheckItem {
            name: "WFP".into(),
            passed: false,
            message: "Driver missing".into(),
        }],
        0,
    );
    let cli_check =
        Cli::try_parse_from(["ouwfctl", "--json", "lock", "check", "--profile", "exam"]).unwrap();
    let mut t_fail = StaticTransport(|| Ok(IpcResponse::PreFlightReport(report.clone())));
    let res = execute_command(&cli_check, &mut t_fail);
    assert_eq!(res.exit_code, 1);
    let parsed: CliOutput<PreFlightReport> = serde_json::from_str(&res.message).unwrap();
    assert!(!parsed.success);
    assert_eq!(parsed.exit_code, 1);
    assert!(parsed.error.is_some());

    // OverlayExhausted & 0x80070070 map to EXIT_OVERLAY_FULL (5)
    let cli_status = Cli::try_parse_from(["ouwfctl", "disable"]).unwrap();
    let mut t_ov = StaticTransport(|| Err(OuwfError::OverlayExhausted));
    assert_eq!(
        execute_command(&cli_status, &mut t_ov).exit_code,
        EXIT_OVERLAY_FULL
    );

    let mut t_err_ov = StaticTransport(|| {
        Ok(IpcResponse::Error {
            code: 0x80070070,
            message: "Disk full".into(),
        })
    });
    assert_eq!(
        execute_command(&cli_status, &mut t_err_ov).exit_code,
        EXIT_OVERLAY_FULL
    );
}
