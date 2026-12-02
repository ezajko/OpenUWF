//! Write Filter Backend & Watchdog Integration Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "backend/driver_backend.rs"]
mod driver_backend;
#[path = "backend/maintenance.rs"]
mod maintenance;
#[path = "backend/mock_backend.rs"]
mod mock_backend;
#[path = "backend/watchdog.rs"]
mod watchdog;
