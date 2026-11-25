//! Pre-Flight Compliance Verification Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::config::expand_system_path;
use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::*;

use super::traits::PreFlightChecker;

/// Production Pre-Flight Compliance Checker verifying system readiness before locking down.
#[derive(Debug, Default, Clone)]
pub struct StandardPreFlightChecker;

impl StandardPreFlightChecker {
    pub fn new() -> Self {
        Self
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

impl PreFlightChecker for StandardPreFlightChecker {
    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError> {
        let mut checks = Vec::new();

        // 1. Profile Semantic Validation
        let profile_valid = profile.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("ProfileSchemaValidation"),
            passed: profile_valid,
            message: if profile_valid {
                String::from("Profile schema and configuration values are valid")
            } else {
                String::from("Profile schema validation failed")
            },
        });

        // 2. Network Containment Rules
        let net_valid = profile.network.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("NetworkPolicyReadiness"),
            passed: net_valid,
            message: if net_valid {
                format!(
                    "Network policy configured (allowed CIDRs: {}, port rules: {})",
                    profile.network.allowed_subnets.len(),
                    profile.network.allowed_port_rules.len()
                )
            } else {
                String::from("Network policy syntax or subnet configuration is invalid")
            },
        });

        // 3. Peripheral & Hardware Policy
        let peri_valid = profile.peripherals.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("PeripheralPolicyReadiness"),
            passed: peri_valid,
            message: if peri_valid {
                format!(
                    "Peripheral policy configured (blocked classes: {}, device blacklists: {})",
                    profile.peripherals.blocked_usb_classes.len(),
                    profile.peripherals.blocked_device_ids.len()
                )
            } else {
                String::from("Peripheral policy configuration is invalid")
            },
        });

        // 4. Execution Policy Readiness
        let exec_valid = profile.execution.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("ProcessSentinelReadiness"),
            passed: exec_valid,
            message: if exec_valid {
                format!(
                    "Execution policy ready (mode: {:?}, monitored binaries: {}, kiosk: {:?})",
                    profile.execution.mode,
                    profile.execution.binaries.len(),
                    profile.execution.kiosk_primary_binary
                )
            } else {
                String::from("Execution policy validation failed")
            },
        });

        // 5. Desktop Shell Policy
        let desktop_valid = profile.desktop.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("DesktopShellReadiness"),
            passed: desktop_valid,
            message: if desktop_valid {
                format!(
                    "Desktop policy valid (display affinity: {}, watermark: {})",
                    profile.desktop.enable_display_affinity,
                    profile.desktop.enable_watermark
                )
            } else {
                String::from("Desktop policy configuration or watermark opacity is invalid")
            },
        });

        // 6. Workspace Path Accessibility
        let workspace_valid = if profile.workspace.enabled {
            let expanded = expand_system_path(&profile.workspace.scratchpad_path_template);
            !expanded.is_empty() && profile.workspace.validate().is_ok()
        } else {
            true
        };
        checks.push(PreFlightCheckItem {
            name: String::from("WorkspacePathAccessibility"),
            passed: workspace_valid,
            message: if workspace_valid {
                if profile.workspace.enabled {
                    format!(
                        "Workspace template resolved: '{}'",
                        expand_system_path(&profile.workspace.scratchpad_path_template)
                    )
                } else {
                    String::from("Workspace is disabled for this profile")
                }
            } else {
                String::from("Workspace path template resolution failed")
            },
        });

        // 7. Update Containment Policy
        let update_valid = profile.updates.validate().is_ok();
        checks.push(PreFlightCheckItem {
            name: String::from("UpdateContainmentReadiness"),
            passed: update_valid,
            message: if update_valid {
                format!(
                    "Update containment ready (block updates: {}, pause BITS: {})",
                    profile.updates.block_windows_update,
                    profile.updates.pause_bits_service
                )
            } else {
                String::from("Update containment policy is invalid")
            },
        });

        let now = Self::current_timestamp();
        Ok(PreFlightReport::new(profile.name.clone(), checks, now))
    }
}
