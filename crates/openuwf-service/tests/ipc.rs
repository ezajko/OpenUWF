//! IPC Dispatcher, Auth & Dual-Pipe Server Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "ipc/auth.rs"]
mod auth;
#[path = "ipc/dispatcher.rs"]
mod dispatcher;
#[path = "ipc/pipe_server.rs"]
mod pipe_server;
