//! Master Coordinator Orchestrating All Workstation Lockdown Subdomains
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::*;
use sha2::{Digest, Sha256};

use super::traits::*;

/// Production Session Coordinator orchestrating the 7 lockdown subdomains.
pub struct StandardLockdownCoordinator {
    state: LockdownState,
    profile: Option<LockdownProfile>,
    network: Box<dyn NetworkContainmentEngine>,
    peripherals: Box<dyn PeripheralControlEngine>,
    execution: Box<dyn ProcessSentinelEngine>,
    desktop: Box<dyn DesktopShellEngine>,
    environment: Box<dyn EnvironmentGuardEngine>,
    workspace: Box<dyn WorkspaceManager>,
    updates: Box<dyn UpdateContainmentEngine>,
    pre_flight: Box<dyn PreFlightChecker>,
    violations: Mutex<Vec<SessionViolation>>,
    last_notified_milestone: Option<u32>,
}

impl StandardLockdownCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Box<dyn NetworkContainmentEngine>,
        peripherals: Box<dyn PeripheralControlEngine>,
        execution: Box<dyn ProcessSentinelEngine>,
        desktop: Box<dyn DesktopShellEngine>,
        environment: Box<dyn EnvironmentGuardEngine>,
        workspace: Box<dyn WorkspaceManager>,
        updates: Box<dyn UpdateContainmentEngine>,
        pre_flight: Box<dyn PreFlightChecker>,
    ) -> Self {
        Self {
            state: LockdownState::Unlocked,
            profile: None,
            network,
            peripherals,
            execution,
            desktop,
            environment,
            workspace,
            updates,
            pre_flight,
            violations: Mutex::new(Vec::new()),
            last_notified_milestone: None,
        }
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Constant-time verification of a break-glass secret against a configured secret or SHA-256 hex digest.
    fn verify_break_glass_secret(configured: &str, candidate: &str) -> bool {
        if openuwf_protocol::lockdown::session::is_placeholder_break_glass_secret(configured)
            || candidate.trim().is_empty()
        {
            return false;
        }
        let candidate_hash: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        let expected_hash: [u8; 32] =
            if configured.len() == 64 && configured.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut out = [0u8; 32];
                for (idx, chunk) in configured.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                    if let Ok(s) = std::str::from_utf8(chunk) {
                        out[idx] = u8::from_str_radix(s, 16).unwrap_or(0);
                    }
                }
                out
            } else {
                Sha256::digest(configured.as_bytes()).into()
            };

        let mut diff = 0u8;
        for (a, b) in expected_hash.iter().zip(candidate_hash.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    fn teardown_subdomains(&mut self, submit_workspace: bool) {
        if let Some(profile) = &self.profile {
            if profile.workspace.enabled {
                if submit_workspace {
                    let _ = self.workspace.package_and_submit(&profile.workspace);
                }
                if profile.workspace.purge_on_exit {
                    let _ = self.workspace.purge_scratchpad(&profile.workspace);
                }
            }
        }

        let _ = self.updates.clear_policy();
        let _ = self.environment.clear_policy();
        let _ = self.desktop.clear_policy();
        let _ = self.execution.clear_policy();
        let _ = self.peripherals.clear_policy();
        let _ = self.network.clear_policy();
    }
}

impl LockdownCoordinator for StandardLockdownCoordinator {
    fn current_state(&self) -> LockdownState {
        self.state.clone()
    }

    fn active_profile(&self) -> Option<LockdownProfile> {
        self.profile.clone()
    }

    fn check_readiness(&self, profile: &LockdownProfile) -> Result<PreFlightReport, LockdownError> {
        profile
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;
        self.pre_flight.check_readiness(profile)
    }

    fn apply_profile(&mut self, profile: LockdownProfile) -> Result<(), LockdownError> {
        if self.state.is_locked() {
            return Err(LockdownError::IllegalStateTransition {
                current: format!("{:?}", self.state),
                target: String::from("Locked"),
            });
        }

        profile
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        // 1. Pre-Flight Verification
        let report = self.pre_flight.check_readiness(&profile)?;
        if !report.is_ready {
            return Err(LockdownError::PreFlightFailed(report.failed_checks().len()));
        }

        self.state = LockdownState::Validating {
            profile_name: profile.name.clone(),
        };

        // 2. Sequential Subdomain Enforcement
        if let Err(e) = self.network.apply_policy(&profile.network) {
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if let Err(e) = self.peripherals.apply_policy(&profile.peripherals) {
            let _ = self.peripherals.clear_policy();
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if let Err(e) = self.execution.apply_policy(&profile.execution) {
            let _ = self.execution.clear_policy();
            let _ = self.peripherals.clear_policy();
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if let Err(e) = self.desktop.apply_policy(&profile.desktop) {
            let _ = self.desktop.clear_policy();
            let _ = self.execution.clear_policy();
            let _ = self.peripherals.clear_policy();
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if let Err(e) = self.environment.apply_policy(&profile.environment) {
            let _ = self.environment.clear_policy();
            let _ = self.desktop.clear_policy();
            let _ = self.execution.clear_policy();
            let _ = self.peripherals.clear_policy();
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if let Err(e) = self.updates.apply_policy(&profile.updates) {
            let _ = self.updates.clear_policy();
            let _ = self.environment.clear_policy();
            let _ = self.desktop.clear_policy();
            let _ = self.execution.clear_policy();
            let _ = self.peripherals.clear_policy();
            let _ = self.network.clear_policy();
            self.state = LockdownState::Unlocked;
            return Err(e);
        }

        if profile.workspace.enabled {
            if let Err(e) = self.workspace.initialize_scratchpad(&profile.workspace) {
                let _ = self.updates.clear_policy();
                let _ = self.environment.clear_policy();
                let _ = self.desktop.clear_policy();
                let _ = self.execution.clear_policy();
                let _ = self.peripherals.clear_policy();
                let _ = self.network.clear_policy();
                self.state = LockdownState::Unlocked;
                return Err(e);
            }
        }

        let now = Self::current_timestamp();
        let expires_at_utc = if profile.session.duration_minutes > 0 {
            Some(now + (profile.session.duration_minutes as u64 * 60))
        } else {
            None
        };

        self.state = LockdownState::Locked {
            profile_name: profile.name.clone(),
            started_at_utc: now,
            expires_at_utc,
        };
        self.profile = Some(profile);
        self.last_notified_milestone = None;

        Ok(())
    }

    fn release(&mut self, auth_token: Option<&str>) -> Result<(), LockdownError> {
        let already_terminated = match &self.state {
            LockdownState::Locked { .. } => {
                let configured_secret = self
                    .profile
                    .as_ref()
                    .and_then(|p| p.session.break_glass_secret.as_deref());
                match configured_secret {
                    Some(expected) => {
                        let valid = auth_token
                            .is_some_and(|tok| Self::verify_break_glass_secret(expected, tok));
                        if !valid {
                            super::lock_unpoisoned(&self.violations).push(SessionViolation {
                                timestamp_utc: Self::current_timestamp(),
                                subdomain: String::from("Session"),
                                target: String::from("ReleaseLockdown"),
                                action_taken: String::from("REJECT"),
                                details: String::from(
                                    "Invalid or missing authorization token for profile release",
                                ),
                            });
                            return Err(LockdownError::Unauthorized);
                        }
                    }
                    None => {
                        if auth_token.is_some() {
                            return Err(LockdownError::Unauthorized);
                        }
                    }
                }
                false
            }
            LockdownState::BreakGlass { .. } => false,
            LockdownState::Terminating { .. } => true,
            _ => {
                return Err(LockdownError::IllegalStateTransition {
                    current: format!("{:?}", self.state),
                    target: String::from("Unlocked"),
                });
            }
        };

        if !already_terminated {
            self.teardown_subdomains(true);
        }

        self.state = LockdownState::Unlocked;
        self.profile = None;
        self.last_notified_milestone = None;

        Ok(())
    }

    fn break_glass(&mut self, secret: &str) -> Result<(), LockdownError> {
        let profile_name = match &self.state {
            LockdownState::Locked { profile_name, .. } => profile_name.clone(),
            _ => {
                return Err(LockdownError::IllegalStateTransition {
                    current: format!("{:?}", self.state),
                    target: String::from("BreakGlass"),
                });
            }
        };

        let authorized = match self
            .profile
            .as_ref()
            .and_then(|p| p.session.break_glass_secret.as_deref())
        {
            Some(expected_secret) if !expected_secret.is_empty() => {
                Self::verify_break_glass_secret(expected_secret, secret)
            }
            // Break-glass is explicitly disabled when no secret is configured (prevent open bypass).
            _ => false,
        };

        if !authorized {
            super::lock_unpoisoned(&self.violations).push(SessionViolation {
                timestamp_utc: Self::current_timestamp(),
                subdomain: String::from("Session"),
                target: String::from("BreakGlassPIN"),
                action_taken: String::from("REJECT"),
                details: String::from("Invalid or disabled break-glass secret attempt"),
            });
            return Err(LockdownError::Unauthorized);
        }

        // Emergency unlock releases all barriers immediately
        let _ = self.updates.clear_policy();
        let _ = self.environment.clear_policy();
        let _ = self.desktop.clear_policy();
        let _ = self.execution.clear_policy();
        let _ = self.peripherals.clear_policy();
        let _ = self.network.clear_policy();

        self.state = LockdownState::BreakGlass {
            profile_name,
            unlocked_by: String::from("LocalEmergencyAuth"),
            timestamp_utc: Self::current_timestamp(),
        };

        Ok(())
    }

    fn tick(&mut self, current_time_utc: u64) -> Result<SessionTickOutcome, LockdownError> {
        if let LockdownState::Locked {
            expires_at_utc: Some(expires_at),
            ..
        } = self.state
        {
            if current_time_utc >= expires_at {
                // Session expired: submit workspace before tearing down network & containment policies.
                let profile_name = self
                    .profile
                    .as_ref()
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                let action = self
                    .profile
                    .as_ref()
                    .map(|p| p.session.post_session_action)
                    .unwrap_or_default();

                self.teardown_subdomains(true);
                self.state = LockdownState::Terminating {
                    profile_name,
                    action,
                };
                return Ok(SessionTickOutcome::SessionExpired);
            }

            let seconds_left = expires_at - current_time_utc;
            let minutes_left = seconds_left.div_ceil(60);

            if let Some(profile) = &self.profile {
                for &milestone in &profile.session.warning_milestones_minutes {
                    if minutes_left == milestone as u64
                        && self.last_notified_milestone != Some(milestone)
                    {
                        self.last_notified_milestone = Some(milestone);
                        return Ok(SessionTickOutcome::WarningMilestone {
                            minutes_remaining: milestone,
                        });
                    }
                }
            }
        }

        Ok(SessionTickOutcome::NoChange)
    }

    fn violations(&self) -> Vec<SessionViolation> {
        super::lock_unpoisoned(&self.violations).clone()
    }
}
