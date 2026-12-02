//! Fleet Telemetry Beacon, Replay Guard & mTLS/PSK Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "fleet/beacon.rs"]
mod beacon;
#[path = "fleet/mtls_and_psk.rs"]
mod mtls_and_psk;
#[path = "fleet/replay_guard.rs"]
mod replay_guard;
