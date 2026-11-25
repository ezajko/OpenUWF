//! Workstation Lockdown & Containment Framework Contracts
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Subdomain contracts, declarative profile models, and state machine types.

pub mod desktop;
pub mod environment;
pub mod network;
pub mod peripheral;
pub mod process;
pub mod profile;
pub mod report;
pub mod session;
pub mod state;
pub mod update;
pub mod workspace;

pub use desktop::DesktopPolicy;
pub use environment::EnvironmentPolicy;
pub use network::{NetworkPolicy, PortRule, TrafficFilterMode, TransportProtocol};
pub use peripheral::{
    DisplayTopologyPolicy, PeripheralPolicy, USB_CLASS_AUDIO, USB_CLASS_HID,
    USB_CLASS_MASS_STORAGE, USB_CLASS_PRINTER, USB_CLASS_VIDEO, USB_CLASS_WIRELESS_CONTROLLER,
};
pub use process::{ExecutionContainmentMode, ExecutionPolicy, MonitoredBinary};
pub use profile::LockdownProfile;
pub use report::{PreFlightCheckItem, PreFlightReport};
pub use session::{BreakGlassAuthMethod, PostSessionAction, SessionPolicy};
pub use state::{LockdownState, SessionTickOutcome, SessionViolation};
pub use update::UpdatePolicy;
pub use workspace::WorkspacePolicy;
