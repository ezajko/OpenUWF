//! Command Execution Engine & Exit Code Mapping for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use sha2::{Digest, Sha256};

use openuwf_protocol::{IpcRequest, IpcResponse, OuwfError};

use crate::cli::{
    Cli, Commands, ExamAction, ExcludeAction, MaintenanceAction, VolumeAction,
};
use crate::output::CliOutput;
use crate::transport::IpcTransport;

// Deterministic Exit Codes
pub const EXIT_SUCCESS: i32 = 0;
pub const EXIT_GENERAL_ERROR: i32 = 1;
pub const EXIT_AUTH_FAILED: i32 = 2;
pub const EXIT_IPC_UNAVAILABLE: i32 = 3;
pub const EXIT_INVALID_ARGUMENT: i32 = 4;
pub const EXIT_OVERLAY_FULL: i32 = 5;

pub struct ExecutionResult {
    pub exit_code: i32,
    pub message: String,
}

/// Dispatches a parsed CLI command to the IPC transport.
pub fn execute_command(cli: &Cli, transport: &mut dyn IpcTransport) -> ExecutionResult {
    // Perform authentication handshake if passphrase was provided
    if let Some(ref pass) = cli.password {
        let mut hasher = Sha256::new();
        hasher.update(pass.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();

        match transport.transact(&IpcRequest::Authenticate { token_hash: hash }) {
            Ok(IpcResponse::Authenticated { .. }) => {}
            Ok(IpcResponse::Error { code, message }) => {
                let exit_code = if code == 401 {
                    EXIT_AUTH_FAILED
                } else {
                    EXIT_GENERAL_ERROR
                };
                return format_error(cli.json, exit_code, message);
            }
            Err(e) => return map_transport_error(cli.json, e),
            _ => {
                return format_error(
                    cli.json,
                    EXIT_AUTH_FAILED,
                    "Unexpected authentication response from service".into(),
                )
            }
        }
    }

    // Map CLI subcommand to IpcRequest
    let request = match &cli.command {
        Commands::Status { .. } => IpcRequest::GetStatus,
        Commands::Enable { now } => IpcRequest::SetProtection {
            enable: true,
            immediate: *now,
        },
        Commands::Disable { now } => IpcRequest::SetProtection {
            enable: false,
            immediate: *now,
        },
        Commands::Thaw { reboots } => IpcRequest::ThawForReboots { count: *reboots },
        Commands::Volume(args) => match args.action {
            VolumeAction::Protect { drive } => {
                if !drive.is_ascii_alphabetic() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        format!("Invalid drive letter '{drive}': must be A-Z"),
                    );
                }
                IpcRequest::ProtectVolume {
                    drive_letter: drive.to_ascii_uppercase(),
                }
            }
            VolumeAction::Unprotect { drive } => {
                if !drive.is_ascii_alphabetic() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        format!("Invalid drive letter '{drive}': must be A-Z"),
                    );
                }
                IpcRequest::UnprotectVolume {
                    drive_letter: drive.to_ascii_uppercase(),
                }
            }
        },
        Commands::Commit { path } => {
            if path.is_empty() {
                return format_error(
                    cli.json,
                    EXIT_INVALID_ARGUMENT,
                    "Commit path cannot be empty".into(),
                );
            }
            IpcRequest::CommitFile {
                file_path: path.clone(),
            }
        }
        Commands::Exclude(args) => match &args.action {
            ExcludeAction::Add { path } => {
                if path.is_empty() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        "Exclude path cannot be empty".into(),
                    );
                }
                IpcRequest::AddExclusion { path: path.clone() }
            }
            ExcludeAction::Remove { path } => {
                if path.is_empty() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        "Exclude path cannot be empty".into(),
                    );
                }
                IpcRequest::RemoveExclusion { path: path.clone() }
            }
        },
        Commands::Maintenance(args) => match &args.action {
            MaintenanceAction::Run { profile } => IpcRequest::TriggerMaintenance {
                profile_name: profile.clone(),
            },
        },
        Commands::Exam(args) => match &args.action {
            ExamAction::Start {
                allow_url,
                block_usb,
            } => IpcRequest::SetExamMode {
                active: true,
                allowed_lms_url: allow_url.clone(),
                block_usb_storage: *block_usb,
            },
            ExamAction::Stop => IpcRequest::SetExamMode {
                active: false,
                allowed_lms_url: String::new(),
                block_usb_storage: false,
            },
        },
    };

    // Transact with Session 0 Service
    let response = match transport.transact(&request) {
        Ok(resp) => resp,
        Err(err) => return map_transport_error(cli.json, err),
    };

    // Format output
    match response {
        IpcResponse::Success => {
            if cli.json {
                let out = CliOutput::ok("Operation completed successfully");
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                }
            } else {
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: String::from("[SUCCESS] Operation completed successfully."),
                }
            }
        }
        IpcResponse::Status(status) => {
            if cli.json {
                let out = CliOutput::ok(status);
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                }
            } else {
                let mut table = String::new();
                if !cli.quiet {
                    table.push_str("================================================================================\n");
                    table.push_str("  OpenUWF Management CLI (ouwfctl)\n");
                    table.push_str("================================================================================\n");
                }
                table.push_str(&format!("  Backend Type     : {}\n", status.backend_type));
                table.push_str(&format!(
                    "  Current State    : {}\n",
                    if status.is_currently_protected {
                        "FROZEN (Protected)"
                    } else {
                        "THAWED (Unprotected)"
                    }
                ));
                table.push_str(&format!(
                    "  Next Boot State  : {}\n",
                    if status.is_next_boot_protected {
                        "FROZEN"
                    } else {
                        "THAWED"
                    }
                ));
                table.push_str(&format!(
                    "  Thaw Counter     : {} reboots remaining\n",
                    status.thaw_reboots_remaining
                ));
                table.push_str("\n[PROTECTED VOLUMES]\n");
                table.push_str("  Drive   Status      Exclusions\n");
                table.push_str("  -----   ---------   ----------\n");
                for vol in &status.volumes {
                    table.push_str(&format!(
                        "  {}:      {}   {} paths\n",
                        vol.drive_letter,
                        if vol.is_protected {
                            "PROTECTED"
                        } else {
                            "UNPROTECT"
                        },
                        vol.active_exclusions_count
                    ));
                }
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: table,
                }
            }
        }
        IpcResponse::OverlayTelemetry(telemetry) => {
            if cli.json {
                let out = CliOutput::ok(telemetry);
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                }
            } else {
                let mut out = String::new();
                out.push_str(&format!(
                    "  Overlay Usage     : {:.1}%\n",
                    telemetry.usage_percentage
                ));
                out.push_str(&format!(
                    "  Tier 1 RAM Used   : {} MB / {} MB\n",
                    telemetry.tier1_ram_used_bytes / (1024 * 1024),
                    telemetry.tier1_ram_max_bytes / (1024 * 1024)
                ));
                out.push_str(&format!(
                    "  Tier 2 Disk Used  : {} MB / {} MB\n",
                    telemetry.tier2_disk_used_bytes / (1024 * 1024),
                    telemetry.tier2_disk_max_bytes / (1024 * 1024)
                ));
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: out,
                }
            }
        }
        IpcResponse::Error { code, message } => {
            let exit_code = if code == 0x80070070 {
                EXIT_OVERLAY_FULL
            } else {
                EXIT_GENERAL_ERROR
            };
            format_error(cli.json, exit_code, message)
        }
        _ => format_error(
            cli.json,
            EXIT_GENERAL_ERROR,
            "Received unexpected response from service".into(),
        ),
    }
}

fn map_transport_error(json: bool, err: OuwfError) -> ExecutionResult {
    match err {
        OuwfError::IpcTransport(msg) => format_error(json, EXIT_IPC_UNAVAILABLE, msg),
        OuwfError::AuthenticationFailed => format_error(
            json,
            EXIT_AUTH_FAILED,
            "Authentication failed: invalid passphrase".into(),
        ),
        OuwfError::OverlayExhausted => format_error(
            json,
            EXIT_OVERLAY_FULL,
            "Overlay storage capacity exhausted".into(),
        ),
        other => format_error(json, EXIT_GENERAL_ERROR, format!("{other}")),
    }
}

fn format_error(json: bool, exit_code: i32, message: String) -> ExecutionResult {
    if json {
        let out: CliOutput<()> = CliOutput::err(exit_code, message);
        ExecutionResult {
            exit_code,
            message: serde_json::to_string_pretty(&out).unwrap_or_default(),
        }
    } else {
        ExecutionResult {
            exit_code,
            message: format!("[ERROR] {message}"),
        }
    }
}
