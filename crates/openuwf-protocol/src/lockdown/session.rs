//! Subdomain 1.7: Session Policy & Administrative Lifecycle Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Method utilized to authorize an offline emergency break-glass unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BreakGlassAuthMethod {
    #[default]
    AdminPassphrase,
    ProctorPin,
    TotpToken,
}

/// Action to execute when a lockdown session completes or expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PostSessionAction {
    #[default]
    RebootAndRestore,
    MaintainCurrentState,
    RemainLocked,
}

/// Declarative session policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub duration_minutes: u32,
    pub warning_milestones_minutes: Vec<u32>,
    pub break_glass_auth: BreakGlassAuthMethod,
    pub break_glass_secret: Option<String>,
    pub post_session_action: PostSessionAction,
    pub tick_interval_seconds: u32,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            duration_minutes: 0, // 0 = indefinite session
            warning_milestones_minutes: vec![15, 5, 1],
            break_glass_auth: BreakGlassAuthMethod::AdminPassphrase,
            break_glass_secret: None,
            post_session_action: PostSessionAction::RebootAndRestore,
            tick_interval_seconds: 1,
        }
    }
}

/// Returns `true` if `secret` is empty or an unconfigured template placeholder.
pub fn is_placeholder_break_glass_secret(secret: &str) -> bool {
    let trimmed = secret.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("replace_with_sha256_hex_digest")
        || trimmed.eq_ignore_ascii_case("changeme")
        || trimmed.eq_ignore_ascii_case("placeholder")
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
}

impl SessionPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.tick_interval_seconds == 0 {
            return Err(ConfigError::InvalidValue(
                "tick_interval_seconds must be greater than 0",
            ));
        }
        if let Some(ref secret) = self.break_glass_secret {
            if is_placeholder_break_glass_secret(secret) {
                return Err(ConfigError::InvalidValue(
                    "break_glass_secret cannot be empty or a placeholder string",
                ));
            }
        }
        for &milestone in &self.warning_milestones_minutes {
            if self.duration_minutes > 0 && milestone >= self.duration_minutes {
                return Err(ConfigError::InvalidValue(
                    "warning milestone minutes must be strictly less than duration_minutes",
                ));
            }
        }
        Ok(())
    }
}
