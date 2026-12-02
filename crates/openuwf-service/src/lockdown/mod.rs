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
pub mod wfp;
pub mod workspace;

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
    SERVICE_USOSVC, SERVICE_WAASMEDICSVC, SERVICE_WUAUSERV, TASK_UPDATE_ORCHESTRATOR,
    TASK_WAASMEDIC, VAL_AU_OPTIONS, VAL_NO_AUTO_REBOOT_WITH_USERS, VAL_NO_AUTO_UPDATE,
};
pub use wfp::{CompiledFilterRule, FilterAction, WfpEngineStatus, WfpNetworkContainmentEngine};
pub use workspace::DefaultWorkspaceManager;

use std::sync::{Mutex, MutexGuard};

use openuwf_protocol::LockdownError;

/// Acquire a lockdown mutex, recovering inner state if poisoned by an earlier panic.
pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// Acquire a lockdown mutex, returning a typed `LockdownError` if poisoned.
pub(crate) fn lock_checked<'a, T>(
    mutex: &'a Mutex<T>,
    subsystem: &str,
) -> Result<MutexGuard<'a, T>, LockdownError> {
    mutex.lock().map_err(|_| {
        LockdownError::EnforcementFailed(
            subsystem.to_string(),
            String::from("Internal mutex poisoned"),
        )
    })
}
