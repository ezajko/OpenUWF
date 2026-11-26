//! Mock Executor and Exit Code Verification Tests for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use openuwf_ctl::cli::Cli;
use openuwf_ctl::executor::{
    execute_command, EXIT_AUTH_FAILED, EXIT_INVALID_ARGUMENT, EXIT_IPC_UNAVAILABLE, EXIT_SUCCESS,
};
use openuwf_ctl::output::CliOutput;
use openuwf_ctl::transport::MockIpcTransport;
use openuwf_protocol::{FilterStatusDto, IpcRequest, IpcResponse, OuwfError, VolumeStatusDto};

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
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};

    let tmp_cfg = std::env::temp_dir().join(format!(
        "openuwf_ctl_df_status_{}_{:?}.toml",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut cfg = OpenUwfConfig::default();
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 4096,
        auto_mount: true,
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
    use openuwf_protocol::config::{OpenUwfConfig, ProtectionMode, ThawSpaceConfig};

    let tmp_cfg = std::env::temp_dir().join(format!(
        "openuwf_ctl_ts_{}_{:?}.toml",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut cfg = OpenUwfConfig::default();
    cfg.protection_mode = ProtectionMode::DeepFreeze;
    cfg.thaw_space = ThawSpaceConfig {
        enabled: true,
        drive_letter: 'T',
        vhdx_path: String::from(r"C:\ProgramData\OpenUWF\thawspace.vhdx"),
        size_mb: 2048,
        auto_mount: true,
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
        state: openuwf_protocol::lockdown::LockdownState::Locked {
            profile_name: String::from("academic-exam"),
            started_at_utc: 1000,
            expires_at_utc: Some(2000),
        },
        active_profile: Some(openuwf_protocol::lockdown::LockdownProfile::default()),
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
    let report = openuwf_protocol::lockdown::PreFlightReport::new(
        String::from("default"),
        vec![openuwf_protocol::lockdown::PreFlightCheckItem {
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
    let overlay_dto = openuwf_protocol::OverlayTelemetryDto {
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
