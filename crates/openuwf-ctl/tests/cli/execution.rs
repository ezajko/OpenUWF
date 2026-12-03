//! Command Execution, Auth Wrapping, JSON Output & Exit Code Tests for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::collections::VecDeque;

use clap::Parser;
use openuwf_ctl::cli::{Cli, Commands, FleetAction};
use openuwf_ctl::executor::{
    execute_command, EXIT_AUTH_FAILED, EXIT_GENERAL_ERROR, EXIT_INVALID_ARGUMENT,
    EXIT_IPC_UNAVAILABLE, EXIT_OVERLAY_FULL, EXIT_SUCCESS,
};
use openuwf_ctl::output::CliOutput;
#[cfg(not(windows))]
use openuwf_ctl::transport::NamedPipeTransport;
use openuwf_ctl::transport::{validate_response_header, IpcTransport, MockIpcTransport};
use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};
use openuwf_protocol::error::ProtocolError;
use openuwf_protocol::ipc::{
    IpcHeader, IpcMessageType, IpcRequest, IpcResponse, OverlayTelemetryDto, OUWF_IPC_MAGIC,
    OUWF_IPC_VERSION,
};
use openuwf_protocol::lockdown::{
    LockdownProfile, LockdownState, PreFlightCheckItem, PreFlightReport,
};
use openuwf_protocol::{
    compute_challenge_proof, FilterStatusDto, OuwfError, VolumeStatusDto, MIN_PBKDF2_ITERATIONS,
};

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
    assert_eq!(
        transport.recorded_requests,
        vec![IpcRequest::GetStatus, IpcRequest::GetOverlayTelemetry]
    );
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
fn test_status_reports_deep_freeze_mode_and_thaw_space_from_config() {
    let tmp_cfg = std::env::temp_dir().join(format!(
        "openuwf_ctl_df_status_{}_{:?}.toml",
        std::process::id(),
        std::thread::current().id()
    ));
    let cfg = OpenUwfConfig {
        protection_mode: ProtectionMode::DeepFreeze,
        thaw_space: ThawSpaceConfig {
            enabled: true,
            drive_letter: 'T',
            vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
            size_mb: 4096,
            auto_mount: true,
        },
        ..Default::default()
    };
    std::fs::write(&tmp_cfg, toml::to_string(&cfg).unwrap()).unwrap();

    let status_dto = FilterStatusDto {
        backend_type: String::from("OpenUwfDriver"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 120,
        volumes: Vec::new(),
    };
    let cli = Cli::try_parse_from(vec![
        "ouwfctl",
        "--config",
        tmp_cfg.to_str().unwrap(),
        "--json",
        "status",
    ])
    .unwrap();
    let mut transport = MockIpcTransport::new(vec![
        Ok(IpcResponse::Status(status_dto)),
        Err(OuwfError::IpcTransport(String::from("overlay unavailable"))),
    ]);
    let res = execute_command(&cli, &mut transport);
    assert_eq!(res.exit_code, EXIT_SUCCESS);
    assert!(res.message.contains("\"protection_mode\": \"DeepFreeze\""));
    assert!(res.message.contains("\"thaw_space_drive\": \"T\""));

    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn test_thawspace_cli_subcommands_status_init_attach_detach() {
    let tmp_cfg = std::env::temp_dir().join(format!(
        "openuwf_ctl_ts_{}_{:?}.toml",
        std::process::id(),
        std::thread::current().id()
    ));
    let cfg = OpenUwfConfig {
        protection_mode: ProtectionMode::DeepFreeze,
        thaw_space: ThawSpaceConfig {
            enabled: true,
            drive_letter: 'T',
            vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
            size_mb: 2048,
            auto_mount: true,
        },
        ..Default::default()
    };
    std::fs::write(&tmp_cfg, toml::to_string(&cfg).unwrap()).unwrap();

    for sub in ["status", "init", "attach", "detach"] {
        let cli = Cli::try_parse_from(vec![
            "ouwfctl",
            "--config",
            tmp_cfg.to_str().unwrap(),
            "--json",
            "thawspace",
            sub,
        ])
        .unwrap();
        let mut transport = MockIpcTransport::new(vec![]);
        let res = execute_command(&cli, &mut transport);
        assert_eq!(res.exit_code, EXIT_SUCCESS);
        assert!(res.message.contains(&format!("\"action\": \"{sub}\"")));
        assert!(res.message.contains("\"drive_letter\": \"T\""));
    }

    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn test_auth_failure_exit_code() {
    let cli =
        Cli::try_parse_from(vec!["ouwfctl", "--password", "wrongpassword", "enable"]).unwrap();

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

#[test]
fn test_lock_status_mock_execution() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "lock", "status"]).unwrap();
    let resp = IpcResponse::LockdownStatus {
        state: LockdownState::Locked {
            profile_name: String::from("academic-exam"),
            started_at_utc: 1000,
            expires_at_utc: Some(2000),
        },
        active_profile: Some(LockdownProfile::default()),
        seconds_remaining: Some(1000),
    };

    let mut transport = MockIpcTransport::new(vec![Ok(resp)]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert!(result.message.contains("LOCKED (Session Active)"));
    assert!(result.message.contains("Remaining Time"));
    assert_eq!(
        transport.recorded_requests,
        vec![IpcRequest::QueryLockdownStatus]
    );
}

#[test]
fn test_lock_apply_mock_execution() {
    let cli = Cli::try_parse_from(vec![
        "ouwfctl",
        "lock",
        "apply",
        "--profile",
        "academic-exam",
        "--duration-minutes",
        "60",
    ])
    .unwrap();

    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::Success)]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert_eq!(transport.recorded_requests.len(), 1);
    match &transport.recorded_requests[0] {
        IpcRequest::ApplyLockdownProfile { profile } => {
            assert_eq!(profile.name, "academic-exam");
            assert_eq!(profile.session.duration_minutes, 60);
        }
        _ => panic!("Expected ApplyLockdownProfile request"),
    }
}

#[test]
fn test_lock_check_mock_execution() {
    let cli =
        Cli::try_parse_from(vec!["ouwfctl", "lock", "check", "--profile", "default"]).unwrap();
    let report = PreFlightReport::new(
        String::from("default"),
        vec![PreFlightCheckItem {
            name: String::from("NetworkCheck"),
            passed: true,
            message: String::from("All network rules valid"),
        }],
        1000,
    );

    let mut transport = MockIpcTransport::new(vec![Ok(IpcResponse::PreFlightReport(report))]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert!(result.message.contains("[PASS] ALL CHECKS PASSED"));
    assert!(result.message.contains("NetworkCheck"));
}

#[test]
fn test_thaw_zero_reboots_rejected() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "thaw", "--reboots", "0"]).unwrap();
    let mut transport = MockIpcTransport::new(Vec::new());

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_INVALID_ARGUMENT);
    assert!(result.message.contains("greater than 0"));
}

#[test]
fn test_status_includes_overlay_telemetry() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "--json", "status", "--verbose"]).unwrap();
    let status_dto = FilterStatusDto {
        backend_type: String::from("MockBackend"),
        is_currently_protected: true,
        is_next_boot_protected: true,
        thaw_reboots_remaining: 0,
        uptime_seconds: 300,
        volumes: Vec::new(),
    };
    let overlay_dto = OverlayTelemetryDto {
        overlay_type: 2,
        tier1_ram_used_bytes: 128 * 1024 * 1024,
        tier1_ram_max_bytes: 1024 * 1024 * 1024,
        tier2_disk_used_bytes: 0,
        tier2_disk_max_bytes: 20 * 1024 * 1024 * 1024,
        usage_percentage: 12.5,
        warning_threshold_percent: 80,
        critical_threshold_percent: 92,
    };

    let mut transport = MockIpcTransport::new(vec![
        Ok(IpcResponse::Status(status_dto)),
        Ok(IpcResponse::OverlayTelemetry(overlay_dto)),
    ]);
    let result = execute_command(&cli, &mut transport);

    assert_eq!(result.exit_code, EXIT_SUCCESS);
    assert!(result.message.contains("\"overlay\""));
    assert!(result.message.contains("12.5"));
}

#[test]
fn test_account_locked_out_exit_code() {
    let cli = Cli::try_parse_from(vec!["ouwfctl", "--password", "bad", "status"]).unwrap();
    let mut transport = MockIpcTransport::new(vec![Err(OuwfError::AccountLockedOut)]);

    let result = execute_command(&cli, &mut transport);
    assert_eq!(result.exit_code, EXIT_AUTH_FAILED);
}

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
    struct StaticTransport<F: FnMut() -> Result<IpcResponse, OuwfError> + Send + Sync>(F);
    impl<F: FnMut() -> Result<IpcResponse, OuwfError> + Send + Sync> IpcTransport
        for StaticTransport<F>
    {
        fn transact(&mut self, _req: &IpcRequest) -> Result<IpcResponse, OuwfError> {
            (self.0)()
        }
    }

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

    #[cfg(not(windows))]
    {
        let mut pipe = NamedPipeTransport::new(r"\\.\pipe\OpenUWF_IPC".into(), 5);
        assert!(matches!(
            pipe.transact(&IpcRequest::GetStatus),
            Err(OuwfError::IpcTransport(_))
        ));
    }

    assert_eq!(
        openuwf_ctl::transport::timeout_secs_to_ms(5).unwrap(),
        5_000
    );
    assert_eq!(
        openuwf_ctl::transport::timeout_secs_to_ms(u64::MAX).unwrap(),
        u32::MAX
    );
    assert!(openuwf_ctl::transport::timeout_secs_to_ms(0).is_err());

    let mut zero_timeout_pipe = NamedPipeTransport::new(r"\\.\pipe\OpenUWF_IPC".into(), 0);
    assert!(matches!(
        zero_timeout_pipe.transact(&IpcRequest::GetStatus),
        Err(OuwfError::Config(_))
    ));
}

#[test]
fn test_ctl_wraps_privileged_request_with_session_token() {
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
