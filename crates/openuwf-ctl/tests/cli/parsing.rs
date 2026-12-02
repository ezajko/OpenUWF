//! CLI Parsing Integration Tests for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use openuwf_ctl::cli::{Cli, Commands, ExcludeAction, LockAction, MaintenanceAction, VolumeAction};

#[test]
fn test_cli_parse_status() {
    let args = vec!["ouwfctl", "status", "--verbose"];
    let cli = Cli::try_parse_from(args).expect("Status parse failed");
    assert_eq!(cli.command, Commands::Status { verbose: true });
    assert!(!cli.json);
    assert!(!cli.quiet);
}

#[test]
fn test_cli_parse_global_flags() {
    let args = vec![
        "ouwfctl",
        "--json",
        "--quiet",
        "--pipe",
        r"\\.\pipe\CustomPipe",
        "--timeout",
        "30",
        "--password",
        "secret123",
        "enable",
        "--now",
    ];
    let cli = Cli::try_parse_from(args).expect("Parse failed");
    assert!(cli.json);
    assert!(cli.quiet);
    assert_eq!(cli.pipe, r"\\.\pipe\CustomPipe");
    assert_eq!(cli.timeout, 30);
    assert_eq!(cli.password.as_deref(), Some("secret123"));
    assert_eq!(cli.command, Commands::Enable { now: true });
}

#[test]
fn test_cli_parse_volume_commands() {
    let protect_args = vec!["ouwfctl", "volume", "protect", "C"];
    let cli = Cli::try_parse_from(protect_args).expect("Volume protect parse failed");
    match cli.command {
        Commands::Volume(args) => assert_eq!(args.action, VolumeAction::Protect { drive: 'C' }),
        _ => panic!("Expected volume command"),
    }

    let unprotect_args = vec!["ouwfctl", "volume", "unprotect", "D"];
    let cli = Cli::try_parse_from(unprotect_args).expect("Volume unprotect parse failed");
    match cli.command {
        Commands::Volume(args) => assert_eq!(args.action, VolumeAction::Unprotect { drive: 'D' }),
        _ => panic!("Expected volume command"),
    }
}

#[test]
fn test_cli_parse_thaw() {
    let args = vec!["ouwfctl", "thaw", "--reboots", "5"];
    let cli = Cli::try_parse_from(args).expect("Thaw parse failed");
    assert_eq!(cli.command, Commands::Thaw { reboots: 5 });
}

#[test]
fn test_cli_parse_commit_and_exclude() {
    let commit_args = vec!["ouwfctl", "commit", r"C:\path\to\file.txt"];
    let cli = Cli::try_parse_from(commit_args).expect("Commit parse failed");
    assert_eq!(
        cli.command,
        Commands::Commit {
            path: String::from(r"C:\path\to\file.txt"),
        }
    );

    let exclude_args = vec!["ouwfctl", "exclude", "add", r"C:\Data"];
    let cli = Cli::try_parse_from(exclude_args).expect("Exclude parse failed");
    match cli.command {
        Commands::Exclude(args) => assert_eq!(
            args.action,
            ExcludeAction::Add {
                path: String::from(r"C:\Data"),
            }
        ),
        _ => panic!("Expected exclude command"),
    }
}

#[test]
fn test_cli_parse_maintenance_and_exam() {
    let maint_args = vec![
        "ouwfctl",
        "maintenance",
        "run",
        "--profile",
        "lab-base-dev",
        "--timeout",
        "900",
    ];
    let cli = Cli::try_parse_from(maint_args).expect("Maintenance parse failed");
    match cli.command {
        Commands::Maintenance(args) => assert_eq!(
            args.action,
            MaintenanceAction::Run {
                profile: String::from("lab-base-dev"),
                timeout: Some(900),
            }
        ),
        _ => panic!("Expected maintenance command"),
    }
}

#[test]
fn test_cli_parse_lock_commands() {
    let apply_args = vec![
        "ouwfctl",
        "lock",
        "apply",
        "--profile",
        "academic-exam",
        "--duration-minutes",
        "120",
    ];
    let cli = Cli::try_parse_from(apply_args).expect("Lock apply parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(
            args.action,
            LockAction::Apply {
                profile: String::from("academic-exam"),
                duration_minutes: Some(120),
            }
        ),
        _ => panic!("Expected lock apply command"),
    }

    let release_args = vec!["ouwfctl", "lock", "release", "--token", "proctor-pass"];
    let cli = Cli::try_parse_from(release_args).expect("Lock release parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(
            args.action,
            LockAction::Release {
                token: Some(String::from("proctor-pass")),
            }
        ),
        _ => panic!("Expected lock release command"),
    }

    let status_args = vec!["ouwfctl", "lock", "status"];
    let cli = Cli::try_parse_from(status_args).expect("Lock status parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(args.action, LockAction::Status),
        _ => panic!("Expected lock status command"),
    }

    let check_args = vec!["ouwfctl", "lock", "check", "--profile", "default"];
    let cli = Cli::try_parse_from(check_args).expect("Lock check parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(
            args.action,
            LockAction::Check {
                profile: String::from("default"),
            }
        ),
        _ => panic!("Expected lock check command"),
    }

    let bg_args = vec![
        "ouwfctl",
        "lock",
        "break-glass",
        "--secret",
        "supersecretpin",
    ];
    let cli = Cli::try_parse_from(bg_args).expect("Lock break-glass parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(
            args.action,
            LockAction::BreakGlass {
                secret: String::from("supersecretpin"),
            }
        ),
        _ => panic!("Expected lock break-glass command"),
    }

    let list_args = vec!["ouwfctl", "lock", "list"];
    let cli = Cli::try_parse_from(list_args).expect("Lock list parse failed");
    match cli.command {
        Commands::Lock(args) => assert_eq!(args.action, LockAction::List),
        _ => panic!("Expected lock list command"),
    }
}

#[test]
fn test_cli_fleet_discover_defaults_match_telemetry_config() {
    use openuwf_ctl::cli::FleetAction;
    use openuwf_protocol::TelemetryConfig;

    let telemetry_defaults = TelemetryConfig::default();
    let cli = Cli::try_parse_from(["ouwfctl", "fleet", "discover"]).unwrap();
    match cli.command {
        Commands::Fleet(args) => match args.action {
            FleetAction::Discover {
                bind, multicast, ..
            } => {
                assert_eq!(bind, format!("0.0.0.0:{}", telemetry_defaults.beacon_port));
                assert_eq!(multicast, telemetry_defaults.multicast_group);
            }
            other => panic!("Expected Fleet Discover, got {other:?}"),
        },
        _ => panic!("Expected Fleet command"),
    }
}
