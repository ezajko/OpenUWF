//! Pre-Flight Compliance Verification Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

/// Individual verification item in a pre-flight compliance check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreFlightCheckItem {
    pub name: String,
    pub passed: bool,
    pub message: String,
}

/// Comprehensive pre-flight readiness report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreFlightReport {
    pub is_ready: bool,
    pub profile_name: String,
    pub checks: Vec<PreFlightCheckItem>,
    pub timestamp_utc: u64,
}

impl PreFlightReport {
    pub fn new(profile_name: String, checks: Vec<PreFlightCheckItem>, timestamp_utc: u64) -> Self {
        let is_ready = checks.iter().all(|c| c.passed);
        Self {
            is_ready,
            profile_name,
            checks,
            timestamp_utc,
        }
    }

    pub fn failed_checks(&self) -> Vec<&PreFlightCheckItem> {
        self.checks.iter().filter(|c| !c.passed).collect()
    }
}
