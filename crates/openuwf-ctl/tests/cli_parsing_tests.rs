//! CLI Parsing Integration Tests for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use clap::Parser;

use openuwf_ctl::cli::{Cli, Commands, ExamAction, ExcludeAction, MaintenanceAction, VolumeAction};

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
    let maint_args = vec!["ouwfctl", "maintenance", "run", "--profile", "lab-base-dev"];
    let cli = Cli::try_parse_from(maint_args).expect("Maintenance parse failed");
    match cli.command {
        Commands::Maintenance(args) => assert_eq!(
            args.action,
            MaintenanceAction::Run {
                profile: String::from("lab-base-dev"),
            }
        ),
        _ => panic!("Expected maintenance command"),
    }

    let exam_args = vec![
        "ouwfctl",
        "exam",
        "start",
        "--allow-url",
        "https://lms.test.edu",
        "--block-usb",
    ];
    let cli = Cli::try_parse_from(exam_args).expect("Exam parse failed");
    match cli.command {
        Commands::Exam(args) => assert_eq!(
            args.action,
            ExamAction::Start {
                allow_url: String::from("https://lms.test.edu"),
                block_usb: true,
            }
        ),
        _ => panic!("Expected exam command"),
    }
}
