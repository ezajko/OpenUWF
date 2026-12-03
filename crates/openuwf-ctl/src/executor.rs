//! Command Execution Engine & Exit Code Mapping for ouwfctl
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::{
    compute_challenge_proof, expand_system_path, FilterStatusDto, IpcRequest, IpcResponse,
    OuwfError, OverlayTelemetryDto, RemoteFleetCommand, ServiceConfig,
    DEFAULT_MAX_PASSWORD_STDIN_BYTES, MIN_PBKDF2_ITERATIONS,
};

use crate::cli::{
    Cli, Commands, ExcludeAction, FleetAction, LockAction, MaintenanceAction, RemoteActionKind,
    VolumeAction,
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

fn load_or_create_profile(
    path_or_name: &str,
    duration_override: Option<u32>,
) -> Result<LockdownProfile, String> {
    let default_profiles_dir =
        PathBuf::from(expand_system_path(&ServiceConfig::default().profiles_dir));
    let repo_candidate = default_profiles_dir.join(if path_or_name.ends_with(".toml") {
        path_or_name.to_string()
    } else {
        format!("{path_or_name}.toml")
    });

    let mut profile = if Path::new(path_or_name).is_file() {
        let content = std::fs::read_to_string(path_or_name)
            .map_err(|e| format!("Failed to read profile file '{}': {}", path_or_name, e))?;
        toml::from_str::<LockdownProfile>(&content)
            .map_err(|e| format!("Failed to parse profile TOML in '{}': {}", path_or_name, e))?
    } else if repo_candidate.is_file() {
        let content = std::fs::read_to_string(&repo_candidate).map_err(|e| {
            format!(
                "Failed to read profile file '{}': {}",
                repo_candidate.display(),
                e
            )
        })?;
        toml::from_str::<LockdownProfile>(&content).map_err(|e| {
            format!(
                "Failed to parse profile TOML in '{}': {}",
                repo_candidate.display(),
                e
            )
        })?
    } else {
        LockdownProfile {
            name: path_or_name.to_string(),
            ..Default::default()
        }
    };

    if let Some(d) = duration_override {
        profile.session.duration_minutes = d;
    }
    Ok(profile)
}

fn list_repository_profiles() -> Vec<(String, String)> {
    let dir = PathBuf::from(expand_system_path(&ServiceConfig::default().profiles_dir));
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                if let Ok(raw) = std::fs::read_to_string(&path) {
                    if let Ok(profile) = toml::from_str::<LockdownProfile>(&raw) {
                        found.push((profile.name, profile.description));
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

/// Reads a single bounded UTF-8 passphrase line from `reader`, stripping trailing `\r`/`\n`.
pub fn read_password_from_reader<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, String> {
    let mut raw = Vec::new();
    let cap = (max_bytes as u64).saturating_add(2);
    reader
        .take(cap)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("Failed to read passphrase from stdin: {e}"))?;

    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }

    if raw.len() > max_bytes {
        return Err(format!(
            "Passphrase on stdin exceeds maximum length of {max_bytes} bytes"
        ));
    }

    let trimmed = String::from_utf8(raw)
        .map_err(|_| String::from("Failed to decode UTF-8 passphrase from stdin"))?;
    if trimmed.is_empty() {
        return Err(String::from("Empty passphrase supplied on stdin"));
    }
    Ok(trimmed)
}

/// Dispatches a parsed CLI command to the IPC transport.
pub fn execute_command(cli: &Cli, transport: &mut dyn IpcTransport) -> ExecutionResult {
    let resolved_password = if cli.password.is_some() {
        cli.password.clone()
    } else if cli.password_stdin {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        match read_password_from_reader(&mut handle, DEFAULT_MAX_PASSWORD_STDIN_BYTES) {
            Ok(pw) => Some(pw),
            Err(msg) => return format_error(cli.json, EXIT_INVALID_ARGUMENT, msg),
        }
    } else {
        None
    };

    // Perform salted PBKDF2-HMAC-SHA256 challenge-response handshake if passphrase was provided
    let mut session_token: Option<[u8; 32]> = None;
    if let Some(ref pass) = resolved_password {
        let (challenge_nonce, salt, iterations) =
            match transport.transact(&IpcRequest::RequestAuthChallenge) {
                Ok(IpcResponse::AuthChallenge {
                    challenge_nonce,
                    salt,
                    iterations,
                }) => (challenge_nonce, salt, iterations),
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
                        "Unexpected authentication challenge response from service".into(),
                    )
                }
            };

        if iterations < MIN_PBKDF2_ITERATIONS {
            return format_error(
                cli.json,
                EXIT_AUTH_FAILED,
                "Service returned insecure PBKDF2 iteration count".into(),
            );
        }

        let response_mac = compute_challenge_proof(pass, &challenge_nonce, &salt, iterations);
        match transport.transact(&IpcRequest::AuthResponse {
            challenge_nonce,
            response_mac,
        }) {
            Ok(IpcResponse::Authenticated {
                session_token: tok, ..
            }) => {
                session_token = Some(tok);
            }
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
        Commands::Thaw { reboots } => {
            if *reboots == 0 {
                return format_error(
                    cli.json,
                    EXIT_INVALID_ARGUMENT,
                    "Thaw reboot count must be greater than 0".into(),
                );
            }
            IpcRequest::ThawForReboots { count: *reboots }
        }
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
            if path.trim().is_empty() {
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
                if path.trim().is_empty() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        "Exclude path cannot be empty".into(),
                    );
                }
                IpcRequest::AddExclusion { path: path.clone() }
            }
            ExcludeAction::Remove { path } => {
                if path.trim().is_empty() {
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
            MaintenanceAction::Run {
                profile,
                timeout: _,
            } => IpcRequest::TriggerMaintenance {
                profile_name: profile.clone(),
            },
        },
        Commands::Lock(args) => match &args.action {
            LockAction::Apply {
                profile,
                duration_minutes,
            } => {
                let p = match load_or_create_profile(profile, *duration_minutes) {
                    Ok(p) => p,
                    Err(e) => return format_error(cli.json, EXIT_INVALID_ARGUMENT, e),
                };
                IpcRequest::ApplyLockdownProfile { profile: p }
            }
            LockAction::Release { token } => IpcRequest::ReleaseLockdown {
                auth_token: token.clone(),
            },
            LockAction::Status => IpcRequest::QueryLockdownStatus,
            LockAction::Check { profile } => {
                let p = match load_or_create_profile(profile, None) {
                    Ok(p) => p,
                    Err(e) => return format_error(cli.json, EXIT_INVALID_ARGUMENT, e),
                };
                IpcRequest::CheckPreFlight { profile: p }
            }
            LockAction::BreakGlass { secret } => IpcRequest::BreakGlassLockdown {
                secret: secret.clone(),
            },
            LockAction::List => {
                let profiles = list_repository_profiles();
                if cli.json {
                    let out = CliOutput::ok(profiles);
                    return ExecutionResult {
                        exit_code: EXIT_SUCCESS,
                        message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                    };
                } else {
                    let mut s = String::new();
                    if profiles.is_empty() {
                        s.push_str("No .toml profiles found in profile repository.\n");
                    } else {
                        s.push_str("Available Lockdown Profiles:\n");
                        for (name, desc) in profiles {
                            s.push_str(&format!("  * {:<16} - {}\n", name, desc));
                        }
                    }
                    return ExecutionResult {
                        exit_code: EXIT_SUCCESS,
                        message: s,
                    };
                }
            }
        },
        Commands::Fleet(args) => match &args.action {
            FleetAction::Status => IpcRequest::GetStatus,
            FleetAction::Discover {
                bind,
                multicast,
                listen_ms,
                max_packets,
            } => {
                let mcast = if multicast.trim().is_empty() {
                    None
                } else {
                    Some(multicast.as_str())
                };
                return match crate::fleet::discover_beacons(bind, mcast, *listen_ms, *max_packets) {
                    Ok(nodes) => {
                        if cli.json {
                            let out = CliOutput::ok(nodes);
                            ExecutionResult {
                                exit_code: EXIT_SUCCESS,
                                message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                            }
                        } else if nodes.is_empty() {
                            ExecutionResult {
                                exit_code: EXIT_SUCCESS,
                                message: String::from("No OpenUWF fleet beacons discovered.\n"),
                            }
                        } else {
                            let mut s = String::from("Discovered OpenUWF Workstations:\n");
                            for n in nodes {
                                s.push_str(&format!(
                                    "  {:<18} {:<15} {:<7} RAM:{:>4.1}% Disk:{:>4.1}% Lock:{}\n",
                                    n.hostname,
                                    n.ip_address,
                                    n.filter_state,
                                    n.tier1_ram_pct,
                                    n.tier2_disk_pct,
                                    n.lockdown_state
                                ));
                            }
                            ExecutionResult {
                                exit_code: EXIT_SUCCESS,
                                message: s,
                            }
                        }
                    }
                    Err(err) => format_error(cli.json, EXIT_GENERAL_ERROR, err),
                };
            }
            FleetAction::Send {
                target,
                key_id,
                secret,
                action,
                immediate,
                delay_seconds,
                dry_run,
                psk_file,
                tls_ca,
                tls_cert,
                tls_key,
                tls_server_name,
            } => {
                if secret.trim().is_empty() {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        "Fleet signing secret cannot be empty".into(),
                    );
                }
                let cmd = match action {
                    RemoteActionKind::Query => RemoteFleetCommand::QueryTelemetry,
                    RemoteActionKind::Protect => RemoteFleetCommand::SetProtection {
                        enable: true,
                        immediate: *immediate,
                    },
                    RemoteActionKind::Unprotect => RemoteFleetCommand::SetProtection {
                        enable: false,
                        immediate: *immediate,
                    },
                    RemoteActionKind::ReleaseLock => {
                        RemoteFleetCommand::ReleaseLockdown { auth_token: None }
                    }
                    RemoteActionKind::Reboot => RemoteFleetCommand::RebootWorkstation {
                        delay_seconds: *delay_seconds,
                    },
                };
                let now = crate::fleet::current_unix_utc();
                let env =
                    crate::fleet::build_and_sign_envelope(cmd, key_id, secret.as_bytes(), now, now);
                if *dry_run {
                    let msg = if cli.json {
                        let out = CliOutput::ok(env);
                        serde_json::to_string_pretty(&out).unwrap_or_default()
                    } else {
                        serde_json::to_string_pretty(&env).unwrap_or_default()
                    };
                    return ExecutionResult {
                        exit_code: EXIT_SUCCESS,
                        message: msg,
                    };
                }
                let Some(dest) = target.as_deref() else {
                    return format_error(
                        cli.json,
                        EXIT_INVALID_ARGUMENT,
                        "--target <HOST:PORT> is required unless --dry-run is set".into(),
                    );
                };
                let send_res = if let Some(psk_path) = psk_file {
                    match std::fs::read(psk_path)
                        .map_err(|e| format!("Failed to read PSK file '{psk_path}': {e}"))
                        .and_then(|raw| crate::fleet::parse_psk_key(&raw))
                    {
                        Ok(psk) => {
                            crate::fleet::send_signed_envelope_psk(dest, &env, &psk, cli.timeout)
                        }
                        Err(err) => Err(err),
                    }
                } else if let Some(ca_path) = tls_ca {
                    match (
                        std::fs::read(ca_path)
                            .map_err(|e| format!("Failed to read CA file '{ca_path}': {e}")),
                        tls_cert.as_ref().map(|p| {
                            std::fs::read(p)
                                .map_err(|e| format!("Failed to read client cert '{p}': {e}"))
                        }),
                        tls_key.as_ref().map(|p| {
                            std::fs::read(p)
                                .map_err(|e| format!("Failed to read client key '{p}': {e}"))
                        }),
                    ) {
                        (Ok(ca_pem), Some(Ok(c_pem)), Some(Ok(k_pem))) => {
                            crate::fleet::send_signed_envelope_mtls(
                                dest,
                                tls_server_name,
                                &env,
                                &ca_pem,
                                Some(&c_pem),
                                Some(&k_pem),
                                cli.timeout,
                            )
                        }
                        (Ok(ca_pem), None, None) => crate::fleet::send_signed_envelope_mtls(
                            dest,
                            tls_server_name,
                            &env,
                            &ca_pem,
                            None,
                            None,
                            cli.timeout,
                        ),
                        (Err(e), _, _) | (_, Some(Err(e)), _) | (_, _, Some(Err(e))) => Err(e),
                        _ => Err(String::from(
                            "Both --tls-cert and --tls-key must be provided together",
                        )),
                    }
                } else {
                    crate::fleet::send_signed_envelope(dest, &env, cli.timeout)
                };
                return match send_res {
                    Ok(res) => {
                        let code = if res.accepted {
                            EXIT_SUCCESS
                        } else {
                            EXIT_GENERAL_ERROR
                        };
                        let msg = if cli.json {
                            let out = CliOutput::ok(res);
                            serde_json::to_string_pretty(&out).unwrap_or_default()
                        } else {
                            format!("[FLEET] accepted={} message={}", res.accepted, res.message)
                        };
                        ExecutionResult {
                            exit_code: code,
                            message: msg,
                        }
                    }
                    Err(err) => format_error(cli.json, EXIT_GENERAL_ERROR, err),
                };
            }
        },
        Commands::Thawspace(args) => {
            let cfg = cli
                .config
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|s: String| toml::from_str::<openuwf_protocol::OpenUwfConfig>(&s).ok())
                .unwrap_or_default();
            if let Err(err) = cfg.thaw_space.validate() {
                return format_error(
                    cli.json,
                    EXIT_INVALID_ARGUMENT,
                    format!("Invalid ThawSpace configuration: {err}"),
                );
            }
            let action_name = match args.action {
                crate::cli::ThawspaceAction::Status => "status",
                crate::cli::ThawspaceAction::Init => "init",
                crate::cli::ThawspaceAction::Attach => "attach",
                crate::cli::ThawspaceAction::Detach => "detach",
            };
            #[derive(serde::Serialize)]
            struct ThawspaceSummary {
                action: &'static str,
                protection_mode: openuwf_protocol::ProtectionMode,
                enabled: bool,
                drive_letter: char,
                vhdx_path: String,
                size_mb: u64,
                auto_mount: bool,
            }
            let summary = ThawspaceSummary {
                action: action_name,
                protection_mode: cfg.protection_mode,
                enabled: cfg.thaw_space.enabled,
                drive_letter: cfg.thaw_space.drive_letter,
                vhdx_path: cfg.thaw_space.vhdx_path.clone(),
                size_mb: cfg.thaw_space.size_mb,
                auto_mount: cfg.thaw_space.auto_mount,
            };
            let msg = if cli.json {
                let out = CliOutput::ok(summary);
                serde_json::to_string_pretty(&out).unwrap_or_default()
            } else {
                format!(
                    "[THAWSPACE] action={action_name} mode={:?} enabled={} drive={}: size_mb={} vhdx={}",
                    summary.protection_mode,
                    summary.enabled,
                    summary.drive_letter,
                    summary.size_mb,
                    summary.vhdx_path
                )
            };
            return ExecutionResult {
                exit_code: EXIT_SUCCESS,
                message: msg,
            };
        }
    };

    let request = match (session_token, request.is_privileged()) {
        (Some(tok), true) => IpcRequest::WithSession {
            session_token: tok,
            request: Box::new(request),
        },
        _ => request,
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
            let overlay = match transport.transact(&IpcRequest::GetOverlayTelemetry) {
                Ok(IpcResponse::OverlayTelemetry(tel)) => Some(tel),
                _ => None,
            };
            let verbose = matches!(cli.command, Commands::Status { verbose: true });

            let active_cfg = cli
                .config
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|s: String| toml::from_str::<openuwf_protocol::OpenUwfConfig>(&s).ok())
                .unwrap_or_default();
            if cli.json {
                #[derive(serde::Serialize)]
                struct StatusWithOverlay {
                    #[serde(flatten)]
                    status: FilterStatusDto,
                    protection_mode: openuwf_protocol::ProtectionMode,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    thaw_space_drive: Option<char>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    overlay: Option<OverlayTelemetryDto>,
                }
                let thaw_space_drive = if active_cfg.protection_mode
                    == openuwf_protocol::ProtectionMode::DeepFreeze
                    && active_cfg.thaw_space.enabled
                {
                    Some(active_cfg.thaw_space.drive_letter)
                } else {
                    None
                };
                let out = CliOutput::ok(StatusWithOverlay {
                    status,
                    protection_mode: active_cfg.protection_mode,
                    thaw_space_drive,
                    overlay,
                });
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
                match active_cfg.protection_mode {
                    openuwf_protocol::ProtectionMode::Uwf => {
                        table.push_str(
                            "  Protection Mode  : Uwf (FltMgr Exclusions + RAM/Disk Overlay)\n",
                        );
                    }
                    openuwf_protocol::ProtectionMode::DeepFreeze => {
                        if active_cfg.thaw_space.enabled {
                            table.push_str(&format!(
                                "  Protection Mode  : DeepFreeze (ThawSpace {}:)\n",
                                active_cfg.thaw_space.drive_letter
                            ));
                        } else {
                            table.push_str("  Protection Mode  : DeepFreeze\n");
                        }
                    }
                }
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
                if verbose {
                    table.push_str(&format!(
                        "  Service Uptime   : {} seconds\n",
                        status.uptime_seconds
                    ));
                }
                if let Some(tel) = overlay {
                    table.push_str("\n[OVERLAY TELEMETRY]\n");
                    table.push_str(&format!(
                        "  Usage            : {:.1}%\n",
                        tel.usage_percentage
                    ));
                    table.push_str(&format!(
                        "  Tier 1 RAM       : {} MB / {} MB\n",
                        tel.tier1_ram_used_bytes / (1024 * 1024),
                        tel.tier1_ram_max_bytes / (1024 * 1024)
                    ));
                    table.push_str(&format!(
                        "  Tier 2 Disk      : {} MB / {} MB\n",
                        tel.tier2_disk_used_bytes / (1024 * 1024),
                        tel.tier2_disk_max_bytes / (1024 * 1024)
                    ));
                }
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
        IpcResponse::LockdownStatus {
            state,
            active_profile,
            seconds_remaining,
        } => {
            if cli.json {
                #[derive(serde::Serialize)]
                struct LockdownStatusJson {
                    state: String,
                    active_profile: Option<String>,
                    seconds_remaining: Option<u64>,
                }
                let data = LockdownStatusJson {
                    state: format!("{:?}", state),
                    active_profile: active_profile.as_ref().map(|p| p.name.clone()),
                    seconds_remaining,
                };
                let out = CliOutput::ok(data);
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                }
            } else {
                let mut out = String::new();
                if !cli.quiet {
                    out.push_str("================================================================================\n");
                    out.push_str("  OpenUWF Workstation Lockdown Status v1.0.0\n");
                    out.push_str("================================================================================\n");
                }
                let state_label = match &state {
                    openuwf_protocol::lockdown::LockdownState::Unlocked => {
                        "UNLOCKED (Normal Operation)"
                    }
                    openuwf_protocol::lockdown::LockdownState::Validating { .. } => {
                        "VALIDATING (Pre-Flight Checks)"
                    }
                    openuwf_protocol::lockdown::LockdownState::Locked { .. } => {
                        "LOCKED (Session Active)"
                    }
                    openuwf_protocol::lockdown::LockdownState::BreakGlass { .. } => {
                        "BREAK_GLASS (Emergency Override)"
                    }
                    openuwf_protocol::lockdown::LockdownState::Terminating { .. } => {
                        "TERMINATING (Restoring Session)"
                    }
                };
                out.push_str(&format!("  Status               : {}\n", state_label));
                out.push_str(&format!(
                    "  Active Profile       : {}\n",
                    active_profile
                        .as_ref()
                        .map(|p| format!("{} ({})", p.name, p.description))
                        .unwrap_or_else(|| String::from("None"))
                ));
                if let Some(secs) = seconds_remaining {
                    let hrs = secs / 3600;
                    let mins = (secs % 3600) / 60;
                    let rem_sec = secs % 60;
                    out.push_str(&format!(
                        "  Remaining Time       : {:02}:{:02}:{:02}\n",
                        hrs, mins, rem_sec
                    ));
                }

                if let Some(ref p) = active_profile {
                    out.push_str("\n[SUBDOMAIN ENFORCEMENT SUMMARY]\n");
                    out.push_str(&format!(
                        "  Network Containment  : ACTIVE (Mode: {:?}, {} subnets allowed)\n",
                        p.network.mode,
                        p.network.allowed_subnets.len()
                    ));
                    let display_str = match p.peripherals.display_policy {
                        openuwf_protocol::lockdown::DisplayTopologyPolicy::EnforceSingleDisplay => {
                            "ENFORCED"
                        }
                        openuwf_protocol::lockdown::DisplayTopologyPolicy::EnforceMirrorOnly => {
                            "MIRROR_ONLY"
                        }
                        openuwf_protocol::lockdown::DisplayTopologyPolicy::AllowAny => "ALLOW_ANY",
                    };
                    out.push_str(&format!(
                        "  Peripheral Control   : ACTIVE (USB Storage: {}, Single Display: {})\n",
                        if p.peripherals.block_usb_storage {
                            "BLOCKED"
                        } else {
                            "PERMITTED"
                        },
                        display_str
                    ));
                    out.push_str(&format!(
                        "  Process Sentinel     : ACTIVE (Mode: {:?}, {} binaries tracked)\n",
                        p.execution.mode,
                        p.execution.binaries.len()
                    ));
                    out.push_str(&format!(
                        "  Desktop Containment  : ACTIVE (Hotkeys: {}, TaskMgr: {})\n",
                        if p.desktop.suppress_system_hotkeys {
                            "SUPPRESSED"
                        } else {
                            "PERMITTED"
                        },
                        if p.desktop.disable_task_manager {
                            "DISABLED"
                        } else {
                            "ENABLED"
                        }
                    ));
                    out.push_str(&format!(
                        "  Environment Guard    : ACTIVE (Microphone: {}, Sleep: {})\n",
                        if p.environment.mute_microphones {
                            "MUTED"
                        } else {
                            "UNMUTED"
                        },
                        if p.environment.prevent_sleep_and_display_off {
                            "SUPPRESSED"
                        } else {
                            "NORMAL"
                        }
                    ));
                    out.push_str(&format!(
                        "  Workspace Manager    : {}\n",
                        if p.workspace.enabled {
                            format!(
                                "ACTIVE (Scratchpad: {})",
                                p.workspace.scratchpad_path_template
                            )
                        } else {
                            String::from("DISABLED")
                        }
                    ));
                    out.push_str(&format!(
                        "  Update Containment   : ACTIVE (Block Updates: {}, Pause BITS: {})\n",
                        p.updates.block_windows_update, p.updates.pause_bits_service
                    ));
                }
                ExecutionResult {
                    exit_code: EXIT_SUCCESS,
                    message: out,
                }
            }
        }
        IpcResponse::PreFlightReport(report) => {
            if cli.json {
                let (exit_code, out) = if report.is_ready {
                    (EXIT_SUCCESS, CliOutput::ok(report.clone()))
                } else {
                    (
                        EXIT_GENERAL_ERROR,
                        CliOutput {
                            version: String::from("1.0.0"),
                            success: false,
                            exit_code: EXIT_GENERAL_ERROR,
                            data: Some(report.clone()),
                            error: Some(crate::output::CliErrorOutput {
                                code: EXIT_GENERAL_ERROR,
                                message: String::from("Pre-flight compliance checks failed"),
                            }),
                        },
                    )
                };
                ExecutionResult {
                    exit_code,
                    message: serde_json::to_string_pretty(&out).unwrap_or_default(),
                }
            } else {
                let mut out = String::new();
                if !cli.quiet {
                    out.push_str("================================================================================\n");
                    out.push_str("  OpenUWF Pre-Flight Compliance Verification\n");
                    out.push_str("================================================================================\n");
                }
                out.push_str(&format!(
                    "  Target Profile       : {}\n",
                    report.profile_name
                ));
                out.push_str(&format!(
                    "  Readiness Status     : {}\n\n",
                    if report.is_ready {
                        "[PASS] ALL CHECKS PASSED (Ready to Lock)"
                    } else {
                        "[FAIL] PRE-FLIGHT VERIFICATION FAILED"
                    }
                ));
                out.push_str("[COMPLIANCE CHECKS]\n");
                for check in &report.checks {
                    out.push_str(&format!(
                        "  [{}] {:<28} : {}\n",
                        if check.passed { "PASS" } else { "FAIL" },
                        check.name,
                        check.message
                    ));
                }
                ExecutionResult {
                    exit_code: if report.is_ready {
                        EXIT_SUCCESS
                    } else {
                        EXIT_GENERAL_ERROR
                    },
                    message: out,
                }
            }
        }
        IpcResponse::Error { code, message } => {
            let exit_code = if code == 0x80070070 {
                EXIT_OVERLAY_FULL
            } else if code == 401 {
                EXIT_AUTH_FAILED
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
        OuwfError::AuthenticationFailed | OuwfError::AccountLockedOut => {
            format_error(json, EXIT_AUTH_FAILED, format!("{err}"))
        }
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
