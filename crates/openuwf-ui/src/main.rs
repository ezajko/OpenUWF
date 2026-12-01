//! Entrypoint for OpenUWF-UI
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

use clap::Parser;
use std::sync::Arc;

use openuwf_ui::{ApplicationWindow, UiConfig, UiController};

#[derive(Parser, Debug)]
#[command(
    name = "OpenUWF-UI",
    version,
    about = "OpenUWF Native Win32 Administrative Console",
    long_about = "Stealth background daemon and native administrative console for OpenUWF."
)]
struct Args {
    #[arg(
        long,
        help = "Immediately summon window rather than starting in stealth mode"
    )]
    show: bool,
}

fn main() {
    let args = Args::parse();
    let config = UiConfig::default();
    let controller = Arc::new(UiController::new(config));
    let app = ApplicationWindow::new(controller);

    if let Err(e) = app.run_with_visibility(args.show) {
        eprintln!("[ERROR] UI initialization failed: {e}");
        std::process::exit(1);
    }
}
