//! Subdomain 1.7: Lockdown State Machine & Violation Ledger Contracts
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use serde::{Deserialize, Serialize};

use super::session::PostSessionAction;

/// High-level lifecycle states of the Workstation Lockdown Framework.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockdownState {
    Unlocked,
    Validating {
        profile_name: String,
    },
    Locked {
        profile_name: String,
        started_at_utc: u64,
        expires_at_utc: Option<u64>,
    },
    BreakGlass {
        profile_name: String,
        unlocked_by: String,
        timestamp_utc: u64,
    },
    Terminating {
        profile_name: String,
        action: PostSessionAction,
    },
}

impl Default for LockdownState {
    fn default() -> Self {
        Self::Unlocked
    }
}

impl LockdownState {
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked { .. })
    }

    pub fn active_profile_name(&self) -> Option<&str> {
        match self {
            Self::Validating { profile_name }
            | Self::Locked { profile_name, .. }
            | Self::BreakGlass { profile_name, .. }
            | Self::Terminating { profile_name, .. } => Some(profile_name.as_str()),
            Self::Unlocked => None,
        }
    }
}

/// Periodic outcome returned during session coordinator tick evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionTickOutcome {
    NoChange,
    WarningMilestone { minutes_remaining: u32 },
    SessionExpired,
}

/// Recorded security violation event for auditing and proctor reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionViolation {
    pub timestamp_utc: u64,
    pub subdomain: String,
    pub target: String,
    pub action_taken: String,
    pub details: String,
}
