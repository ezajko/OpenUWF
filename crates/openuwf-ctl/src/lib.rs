//! OpenUWF Management CLI Library (`ouwfctl`)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

pub mod cli;
pub mod executor;
pub mod fleet;
pub mod output;
pub mod transport;

pub use cli::{Cli, Commands};
pub use executor::{
    execute_command, ExecutionResult, EXIT_AUTH_FAILED, EXIT_GENERAL_ERROR, EXIT_INVALID_ARGUMENT,
    EXIT_IPC_UNAVAILABLE, EXIT_OVERLAY_FULL, EXIT_SUCCESS,
};
pub use output::{CliErrorOutput, CliOutput};
pub use transport::{IpcTransport, MockIpcTransport, NamedPipeTransport};
