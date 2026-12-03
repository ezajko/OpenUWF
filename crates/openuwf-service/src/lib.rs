//! OpenUWF Session 0 Service Engine Library
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#![forbid(unsafe_code)]

pub mod backend;
pub mod config_store;
pub mod dispatcher;
pub mod ipc_server;
pub mod lockdown;
pub mod maintenance;
pub mod service;
pub mod telemetry;
pub mod thaw_space;
pub mod watchdog;
pub mod wmi;

pub use backend::{
    DriverIoctlTransport, MockWriteFilterBackend, NativeMsUwfBackend, OpenUwfDriverBackend,
    Win32DriverIoctlTransport, WriteFilterBackend,
};
pub use config_store::{ConfigStore, ProfileRepository};
pub use dispatcher::IpcDispatcher;
pub use ipc_server::{IpcEndpointRole, IpcPipeServer};
pub use lockdown::{LockdownCoordinator, StandardLockdownCoordinator};
pub use maintenance::MaintenanceRunner;
pub use service::{OpenUwfService, ServiceBackendKind};
pub use telemetry::{
    parse_subject_cn_from_cert_der, ClientCertIdentity, KeyedSha256Verifier, MtlsManagementServer,
    ReplayGuard, SignatureVerifier, UdpTelemetryBeacon,
};
pub use thaw_space::{
    MockThawSpaceManager, ThawSpaceExtent, ThawSpaceManager, ThawSpaceState, Win32ThawSpaceManager,
};
pub use watchdog::{OverlayWatchdog, WatchdogAction};
