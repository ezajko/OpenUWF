//! Workstation Lockdown & Security Containment Subsystem
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

pub mod coordinator;
pub mod desktop;
pub mod environment;
pub mod mock;
pub mod peripheral;
pub mod preflight;
pub mod process;
pub mod traits;
pub mod update;
pub mod workspace;
pub mod wfp;

pub use coordinator::StandardLockdownCoordinator;
pub use desktop::{DesktopShellStatus, Win32DesktopShellEngine};
pub use environment::{
    EnvironmentGuardStatus, Win32EnvironmentGuardEngine, ES_AWAYMODE_REQUIRED, ES_CONTINUOUS,
    ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, ES_USER_PRESENT,
};
pub use mock::*;
pub use peripheral::{
    DisplayMonitorInfo, PeripheralEngineStatus, PnpDeviceInfo, PnpPeripheralControlEngine,
};
pub use preflight::StandardPreFlightChecker;
pub use process::{ProcessEvaluationRecord, ProcessSentinel, ProcessSentinelStatus};
pub use traits::*;
pub use update::{
    UpdateContainmentStatus, WindowsUpdateController, REG_AU_PATH, SERVICE_BITS, SERVICE_DOSVC,
    SERVICE_USOSVC, SERVICE_WUAUSERV, VAL_AU_OPTIONS, VAL_NO_AUTO_REBOOT_WITH_USERS,
    VAL_NO_AUTO_UPDATE,
};
pub use workspace::DefaultWorkspaceManager;
pub use wfp::{CompiledFilterRule, FilterAction, WfpEngineStatus, WfpNetworkContainmentEngine};
