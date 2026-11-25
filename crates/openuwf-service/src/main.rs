//! OpenUWF Session 0 Service Binary Entrypoint
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use clap::Parser;

use openuwf_protocol::OpenUwfConfig;
use openuwf_service::OpenUwfService;

#[derive(Parser, Debug)]
#[command(
    name = "OpenUWFService",
    version,
    about = "OpenUWF Session 0 System Service",
    long_about = "Windows Service engine providing write filter orchestration, watchdog monitoring, and Named Pipe IPC."
)]
struct Args {
    #[arg(long, help = "Run service interactively in console mode instead of under SCM")]
    console: bool,

    #[arg(long, help = "Use in-memory mock backend instead of live WMI/driver")]
    mock: bool,
}

fn main() {
    let args = Args::parse();
    let config = OpenUwfConfig::default();
    let service = OpenUwfService::new(config, args.mock);

    println!("[INFO] OpenUWF Service initialized.");
    println!("[INFO] Mode: {}", if args.console { "Console/Interactive" } else { "Service Control Manager" });

    if args.console {
        println!("[INFO] Service running. Press Ctrl+C to terminate.");
        // Wait for interrupt in console mode
        std::thread::park();
    } else {
        #[cfg(windows)]
        {
            // Windows Service Control Manager dispatcher binding
        }
        #[cfg(not(windows))]
        {
            println!("[WARN] SCM mode requires Windows. Falling back to console mode.");
            std::thread::park();
        }
    }

    service.stop();
}
