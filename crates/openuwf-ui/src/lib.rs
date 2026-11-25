//! OpenUWF Native Win32 Administration Console Library
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

pub mod config;
pub mod state;
pub mod window;

pub use config::UiConfig;
pub use state::{ActiveTab, IpcTransport, UiController, UiState};
pub use window::ApplicationWindow;
