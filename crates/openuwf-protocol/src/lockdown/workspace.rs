//! Subdomain 1.6: Ephemeral Workspace Ingress & Egress Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Declarative configuration for the ephemeral user scratchpad workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePolicy {
    pub enabled: bool,
    pub scratchpad_path_template: String,
    pub seed_archive_source: Option<String>,
    pub submission_endpoint: Option<String>,
    pub purge_on_exit: bool,
    pub max_scratchpad_bytes: u64,
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            scratchpad_path_template: String::from(r"%SystemDrive%\LockdownWorkspace"),
            seed_archive_source: None,
            submission_endpoint: None,
            purge_on_exit: true,
            max_scratchpad_bytes: 10 * 1024 * 1024 * 1024, // 10 GB limit
        }
    }
}

impl WorkspacePolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.enabled && self.scratchpad_path_template.is_empty() {
            return Err(ConfigError::MissingRequired(
                "scratchpad_path_template must be provided when workspace is enabled",
            ));
        }
        if self.enabled && self.max_scratchpad_bytes < 1024 * 1024 {
            return Err(ConfigError::InvalidValue(
                "max_scratchpad_bytes cannot be less than 1 MB",
            ));
        }
        Ok(())
    }
}
