//! Lockdown Coordinator & Subdomain Engine Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "lockdown/coordinator.rs"]
mod coordinator;
#[path = "lockdown/desktop_shell.rs"]
mod desktop_shell;
#[path = "lockdown/environment.rs"]
mod environment;
#[path = "lockdown/network_wfp.rs"]
mod network_wfp;
#[path = "lockdown/peripherals.rs"]
mod peripherals;
#[path = "lockdown/preflight.rs"]
mod preflight;
#[path = "lockdown/process_sentinel.rs"]
mod process_sentinel;
#[path = "lockdown/updates.rs"]
mod updates;
#[path = "lockdown/win32_enforcement.rs"]
mod win32_enforcement;
#[path = "lockdown/workspace.rs"]
mod workspace;
