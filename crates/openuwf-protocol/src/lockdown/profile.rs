//! Declarative Root Lockdown Profile (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use serde::{Deserialize, Serialize};

use super::{
    desktop::DesktopPolicy, environment::EnvironmentPolicy, network::NetworkPolicy,
    peripheral::PeripheralPolicy, process::ExecutionPolicy, session::SessionPolicy,
    update::UpdatePolicy, workspace::WorkspacePolicy,
};
use crate::error::ConfigError;

/// Declarative profile combining all eight enforcement subdomains.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockdownProfile {
    pub name: String,
    pub description: String,
    pub network: NetworkPolicy,
    pub peripherals: PeripheralPolicy,
    pub execution: ExecutionPolicy,
    pub desktop: DesktopPolicy,
    pub environment: EnvironmentPolicy,
    pub workspace: WorkspacePolicy,
    pub updates: UpdatePolicy,
    pub session: SessionPolicy,
}

impl Default for LockdownProfile {
    fn default() -> Self {
        Self {
            name: String::from("default-strict"),
            description: String::from("Default strict workstation containment profile"),
            network: NetworkPolicy::default(),
            peripherals: PeripheralPolicy::default(),
            execution: ExecutionPolicy::default(),
            desktop: DesktopPolicy::default(),
            environment: EnvironmentPolicy::default(),
            workspace: WorkspacePolicy::default(),
            updates: UpdatePolicy::default(),
            session: SessionPolicy::default(),
        }
    }
}

impl LockdownProfile {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::MissingRequired("name"));
        }
        if self.name.contains('/')
            || self.name.contains('\\')
            || self.name.contains("..")
            || self.name.contains('\0')
        {
            return Err(ConfigError::InvalidValue(
                "profile name cannot contain path separators, '..', or NUL bytes",
            ));
        }
        self.network.validate()?;
        self.peripherals.validate()?;
        self.execution.validate()?;
        self.desktop.validate()?;
        self.environment.validate()?;
        self.workspace.validate()?;
        self.updates.validate()?;
        self.session.validate()?;
        Ok(())
    }
}
