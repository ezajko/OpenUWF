//! IPC Framing, Session Authentication & Fuzz Tests for openuwf-protocol
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[path = "ipc/framing.rs"]
mod framing;
#[path = "ipc/fuzz.rs"]
mod fuzz;
#[path = "ipc/golden_vectors.rs"]
mod golden_vectors;
#[path = "ipc/session_auth.rs"]
mod session_auth;
