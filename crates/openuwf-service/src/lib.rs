//! OpenUWF Session 0 Service Engine Library
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

pub mod backend;
pub mod config_store;
pub mod dispatcher;
pub mod lockdown;
pub mod maintenance;
pub mod service;
pub mod telemetry;
pub mod watchdog;
pub mod wmi;

pub use backend::{MockWriteFilterBackend, NativeMsUwfBackend, WriteFilterBackend};
pub use config_store::{ConfigStore, ProfileRepository};
pub use dispatcher::IpcDispatcher;
pub use lockdown::{LockdownCoordinator, StandardLockdownCoordinator};
pub use maintenance::MaintenanceRunner;
pub use service::OpenUwfService;
pub use telemetry::{
    ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer, ReplayGuard, SignatureVerifier,
    UdpTelemetryBeacon,
};
pub use watchdog::{OverlayWatchdog, WatchdogAction};
