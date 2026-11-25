//! Workstation Lockdown & Security Containment Subsystem
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

pub mod coordinator;
pub mod desktop;
pub mod mock;
pub mod peripheral;
pub mod process;
pub mod traits;
pub mod wfp;

pub use coordinator::StandardLockdownCoordinator;
pub use desktop::{DesktopShellStatus, Win32DesktopShellEngine};
pub use mock::*;
pub use peripheral::{
    DisplayMonitorInfo, PeripheralEngineStatus, PnpDeviceInfo, PnpPeripheralControlEngine,
};
pub use process::{ProcessEvaluationRecord, ProcessSentinel, ProcessSentinelStatus};
pub use traits::*;
pub use wfp::{CompiledFilterRule, FilterAction, WfpEngineStatus, WfpNetworkContainmentEngine};
