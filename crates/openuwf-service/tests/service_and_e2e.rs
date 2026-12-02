//! Service Lifecycle, Configuration Store & Cross-Crate E2E Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

mod common;

#[path = "service_and_e2e/binary.rs"]
mod binary;
#[path = "service_and_e2e/concurrency.rs"]
mod concurrency;
#[path = "service_and_e2e/config_store.rs"]
mod config_store;
#[path = "service_and_e2e/cross_crate.rs"]
mod cross_crate;
