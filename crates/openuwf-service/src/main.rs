//! OpenUWF Session 0 Service Binary Entrypoint
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::Parser;

use openuwf_service::{ConfigStore, OpenUwfService};

#[derive(Parser, Debug)]
#[command(
    name = "OpenUWFService",
    version,
    about = "OpenUWF Session 0 System Service",
    long_about = "Windows Service engine providing write filter orchestration, watchdog monitoring, and Named Pipe IPC."
)]
struct Args {
    #[arg(
        long,
        help = "Run service interactively in console mode instead of under SCM"
    )]
    console: bool,

    #[arg(long, help = "Use in-memory mock backend instead of live WMI/driver")]
    mock: bool,

    #[arg(
        long,
        value_name = "PATH",
        help = "Path to TOML configuration file (overrides OUWF_CONFIG_PATH)"
    )]
    config: Option<PathBuf>,

    #[arg(
        long,
        help = "Write validated default configuration to the resolved config path if missing, then exit"
    )]
    init_config: bool,
}

fn main() {
    let args = Args::parse();
    let config_path = ConfigStore::resolve_path(args.config.as_deref());

    if args.init_config {
        let default_cfg = openuwf_protocol::OpenUwfConfig::default();
        if let Err(e) = ConfigStore::save_atomic(&config_path, &default_cfg) {
            eprintln!(
                "[ERROR] Failed to initialize config at '{}': {e}",
                config_path.display()
            );
            std::process::exit(1);
        }
        println!(
            "[INFO] Initialized configuration at '{}'.",
            config_path.display()
        );
        return;
    }

    let config = match ConfigStore::load_or_default(&config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "[ERROR] Configuration load/validation failed for '{}': {e}",
                config_path.display()
            );
            std::process::exit(1);
        }
    };

    let service = OpenUwfService::new(config, args.mock);

    println!(
        "[INFO] OpenUWF Service initialized (config: {}).",
        config_path.display()
    );
    println!(
        "[INFO] Mode: {}",
        if args.console {
            "Console/Interactive"
        } else {
            "Service Control Manager"
        }
    );

    let _wmi_registrar = match service.register_win32_wmi() {
        Ok(reg) => {
            if reg.is_some() {
                println!(
                    "[INFO] WMI decoupled provider registered ({}).",
                    service.config.service.wmi_namespace
                );
            }
            reg
        }
        Err(err) => {
            eprintln!("[WARN] WMI decoupled provider registration unavailable: {err}");
            None
        }
    };

    let mut handles = match service.spawn_ipc_loops() {
        Ok(ipc_handles) => ipc_handles,
        Err(err) => {
            eprintln!("[ERROR] Failed to start Named Pipe IPC listeners: {err}");
            service.stop();
            std::process::exit(1);
        }
    };
    handles.extend(service.spawn_telemetry_loops());

    let poll_interval = std::time::Duration::from_millis(openuwf_win32::DEFAULT_SHUTDOWN_POLL_MS);

    if args.console {
        println!("[INFO] Service running. Press Ctrl+C to terminate.");
        #[cfg(windows)]
        let _ctrl_guard = openuwf_win32::ConsoleCtrlHookGuard::install(service.stop_signal.clone());
        openuwf_win32::wait_for_stop_signal(&service.stop_signal, poll_interval);
    } else {
        #[cfg(windows)]
        {
            let scm_cfg = openuwf_win32::ScmServiceConfig::default();
            if let Err(err) = openuwf_win32::run_windows_service(
                &scm_cfg,
                service.stop_signal.clone(),
                move |stop| {
                    openuwf_win32::wait_for_stop_signal(&stop, poll_interval);
                    Ok(())
                },
            ) {
                eprintln!("[ERROR] Windows SCM dispatcher failed: {err}");
                service.stop();
            }
        }
        #[cfg(not(windows))]
        {
            println!("[WARN] SCM mode requires Windows. Falling back to console mode.");
            openuwf_win32::wait_for_stop_signal(&service.stop_signal, poll_interval);
        }
    }

    service.stop();
    for handle in handles {
        let _ = handle.join();
    }
    drop(_wmi_registrar);
}
