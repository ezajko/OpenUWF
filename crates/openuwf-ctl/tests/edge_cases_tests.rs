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

#[test]
fn test_ctl_remaining_commands_quiet_json_and_exit_codes() {
    use clap::Parser;
    use openuwf_ctl::cli::Cli;
    use openuwf_ctl::executor::{
        execute_command, EXIT_AUTH_FAILED, EXIT_GENERAL_ERROR, EXIT_INVALID_ARGUMENT, EXIT_SUCCESS,
    };
    use openuwf_ctl::output::CliOutput;
    use openuwf_ctl::transport::{IpcTransport, NamedPipeTransport};
    use openuwf_protocol::error::ProtocolError;
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse, OverlayTelemetryDto};
    use openuwf_protocol::lockdown::LockdownState;
    use openuwf_protocol::OuwfError;
    use std::collections::VecDeque;

    struct QueueTransport {
        responses: VecDeque<Result<IpcResponse, OuwfError>>,
        recorded: Vec<IpcRequest>,
    }
    impl IpcTransport for QueueTransport {
        fn transact(&mut self, req: &IpcRequest) -> Result<IpcResponse, OuwfError> {
            self.recorded.push(req.clone());
            self.responses
                .pop_front()
                .unwrap_or(Ok(IpcResponse::Success))
        }
    }

    // 1. Enable --now, Disable --now, Volume Protect 'c' -> 'C', Unprotect 'd', Commit, Exclude, Exam, Maintenance
    let cases: &[(&[&str], IpcRequest)] = &[
        (
            &["ouwfctl", "enable", "--now"],
            IpcRequest::SetProtection {
                enable: true,
                immediate: true,
            },
        ),
        (
            &["ouwfctl", "disable", "--now"],
            IpcRequest::SetProtection {
                enable: false,
                immediate: true,
            },
        ),
        (
            &["ouwfctl", "volume", "protect", "c"],
            IpcRequest::ProtectVolume { drive_letter: 'C' },
        ),
        (
            &["ouwfctl", "volume", "unprotect", "d"],
            IpcRequest::UnprotectVolume { drive_letter: 'D' },
        ),
        (
            &["ouwfctl", "commit", r"C:\Temp\file.txt"],
            IpcRequest::CommitFile {
                file_path: String::from(r"C:\Temp\file.txt"),
            },
        ),
        (
            &["ouwfctl", "exclude", "add", r"C:\Logs"],
            IpcRequest::AddExclusion {
                path: String::from(r"C:\Logs"),
            },
        ),
        (
            &["ouwfctl", "exclude", "remove", r"C:\Logs"],
            IpcRequest::RemoveExclusion {
                path: String::from(r"C:\Logs"),
            },
        ),
        (
            &["ouwfctl", "maintenance", "run"],
            IpcRequest::TriggerMaintenance {
                profile_name: String::from("default"),
            },
        ),
        (
            &["ouwfctl", "lock", "release", "--token", "tok1"],
            IpcRequest::ReleaseLockdown {
                auth_token: Some(String::from("tok1")),
            },
        ),
        (
            &["ouwfctl", "lock", "break-glass", "--secret", "9999"],
            IpcRequest::BreakGlassLockdown {
                secret: String::from("9999"),
            },
        ),
    ];

    for (args, expected) in cases {
        let cli = Cli::try_parse_from(*args).unwrap();
        let mut t = QueueTransport {
            responses: VecDeque::from(vec![Ok(IpcResponse::Success)]),
            recorded: Vec::new(),
        };
        let res = execute_command(&cli, &mut t);
        assert_eq!(res.exit_code, EXIT_SUCCESS, "failed for {:?}", args);
        assert_eq!(&t.recorded[0], expected);
    }

    // 2. --quiet suppresses ==== banner on lock status
    let cli_quiet = Cli::try_parse_from(["ouwfctl", "--quiet", "lock", "status"]).unwrap();
    let mut t_q = QueueTransport {
        responses: VecDeque::from(vec![Ok(IpcResponse::LockdownStatus {
            state: LockdownState::Unlocked,
            active_profile: None,
            seconds_remaining: None,
        })]),
        recorded: Vec::new(),
    };
    let q_res = execute_command(&cli_quiet, &mut t_q);
    assert_eq!(q_res.exit_code, EXIT_SUCCESS);
    assert!(!q_res.message.contains("===="));

    // 3. --json output for OverlayTelemetry & Lock List
    let cli_tel = Cli::try_parse_from(["ouwfctl", "--json", "enable"]).unwrap();
    let mut t_tel = QueueTransport {
        responses: VecDeque::from(vec![Ok(IpcResponse::OverlayTelemetry(
            OverlayTelemetryDto {
                overlay_type: 2,
                tier1_ram_used_bytes: 0,
                tier1_ram_max_bytes: 1024,
                tier2_disk_used_bytes: 0,
                tier2_disk_max_bytes: 2048,
                usage_percentage: 0.0,
                warning_threshold_percent: 80,
                critical_threshold_percent: 92,
            },
        ))]),
        recorded: Vec::new(),
    };
    let tel_res = execute_command(&cli_tel, &mut t_tel);
    assert_eq!(tel_res.exit_code, EXIT_SUCCESS);
    let parsed_tel: CliOutput<OverlayTelemetryDto> =
        serde_json::from_str(&tel_res.message).unwrap();
    assert!(parsed_tel.success);

    let cli_list = Cli::try_parse_from(["ouwfctl", "--json", "lock", "list"]).unwrap();
    let list_res = execute_command(
        &cli_list,
        &mut QueueTransport {
            responses: VecDeque::new(),
            recorded: Vec::new(),
        },
    );
    assert_eq!(list_res.exit_code, EXIT_SUCCESS);

    // 4. Exit code mappings: 401 -> EXIT_AUTH_FAILED, Auth non-401 -> EXIT_GENERAL_ERROR, Protocol -> EXIT_GENERAL_ERROR
    let cli_401 = Cli::try_parse_from(["ouwfctl", "disable"]).unwrap();
    let mut t_401 = QueueTransport {
        responses: VecDeque::from(vec![Ok(IpcResponse::Error {
            code: 401,
            message: "Unauthorized".into(),
        })]),
        recorded: Vec::new(),
    };
    assert_eq!(
        execute_command(&cli_401, &mut t_401).exit_code,
        EXIT_AUTH_FAILED
    );

    let mut t_proto = QueueTransport {
        responses: VecDeque::from(vec![Err(OuwfError::Protocol(ProtocolError::InvalidMagic))]),
        recorded: Vec::new(),
    };
    assert_eq!(
        execute_command(&cli_401, &mut t_proto).exit_code,
        EXIT_GENERAL_ERROR
    );

    // 5. Malformed profile TOML rejected with EXIT_INVALID_ARGUMENT
    let tmp_dir = std::env::temp_dir();
    let bad_toml = tmp_dir.join("openuwf_bad_test_profile.toml");
    std::fs::write(&bad_toml, "not = [valid toml").unwrap();
    let cli_bad = Cli::try_parse_from([
        "ouwfctl",
        "lock",
        "apply",
        "--profile",
        bad_toml.to_str().unwrap(),
    ])
    .unwrap();
    let mut t_unused = QueueTransport {
        responses: VecDeque::new(),
        recorded: Vec::new(),
    };
    assert_eq!(
        execute_command(&cli_bad, &mut t_unused).exit_code,
        EXIT_INVALID_ARGUMENT
    );
    let _ = std::fs::remove_file(&bad_toml);

    // 6. NamedPipeTransport on Linux returns IpcTransport error
    #[cfg(not(windows))]
    {
        let mut pipe = NamedPipeTransport::new(r"\\.\pipe\OpenUWF_IPC".into(), 5);
        assert!(matches!(
            pipe.transact(&IpcRequest::GetStatus),
            Err(OuwfError::IpcTransport(_))
        ));
    }
}

#[test]
fn test_ctl_wraps_privileged_request_with_session_token() {
    use clap::Parser;
    use openuwf_ctl::cli::Cli;
    use openuwf_ctl::executor::{execute_command, EXIT_AUTH_FAILED, EXIT_SUCCESS};
    use openuwf_ctl::transport::MockIpcTransport;
    use openuwf_protocol::ipc::{IpcRequest, IpcResponse};
    use openuwf_protocol::{compute_challenge_proof, MIN_PBKDF2_ITERATIONS};

    let tok = [0x42u8; 32];
    let nonce = [0x17u8; 32];
    let salt = [0x29u8; 16];
    let expected_mac = compute_challenge_proof("secret", &nonce, &salt, MIN_PBKDF2_ITERATIONS);

    let cli = Cli::try_parse_from(["ouwfctl", "--password", "secret", "enable"]).unwrap();
    let mut transport = MockIpcTransport::new(vec![
        Ok(IpcResponse::AuthChallenge {
            challenge_nonce: nonce,
            salt,
            iterations: MIN_PBKDF2_ITERATIONS,
        }),
        Ok(IpcResponse::Authenticated {
            session_token: tok,
            ttl_seconds: 900,
        }),
        Ok(IpcResponse::Success),
    ]);

    let res = execute_command(&cli, &mut transport);
    assert_eq!(res.exit_code, EXIT_SUCCESS);
    assert_eq!(transport.recorded_requests.len(), 3);
    assert_eq!(
        transport.recorded_requests[0],
        IpcRequest::RequestAuthChallenge
    );
    assert_eq!(
        transport.recorded_requests[1],
        IpcRequest::AuthResponse {
            challenge_nonce: nonce,
            response_mac: expected_mac,
        }
    );
    assert!(matches!(
        transport.recorded_requests[2],
        IpcRequest::WithSession {
            session_token,
            ..
        } if session_token == tok
    ));

    // Reject downgraded weak PBKDF2 iteration counts fail-closed
    let mut weak_transport = MockIpcTransport::new(vec![Ok(IpcResponse::AuthChallenge {
        challenge_nonce: nonce,
        salt,
        iterations: 1,
    })]);
    let weak_res = execute_command(&cli, &mut weak_transport);
    assert_eq!(weak_res.exit_code, EXIT_AUTH_FAILED);
}

#[test]
fn test_validate_response_header_checks_type_and_sequence_id() {
    use openuwf_ctl::transport::validate_response_header;
    use openuwf_protocol::ipc::{IpcHeader, IpcMessageType, OUWF_IPC_MAGIC, OUWF_IPC_VERSION};

    let valid = IpcHeader {
        magic: OUWF_IPC_MAGIC,
        version: OUWF_IPC_VERSION,
        message_type: IpcMessageType::Response as u16,
        payload_len: 1,
        sequence_id: 42,
    };
    assert!(validate_response_header(&valid, 42).is_ok());
    assert!(validate_response_header(&valid, 43).is_err());

    let wrong_type = IpcHeader {
        message_type: IpcMessageType::Request as u16,
        ..valid
    };
    assert!(validate_response_header(&wrong_type, 42).is_err());
}
