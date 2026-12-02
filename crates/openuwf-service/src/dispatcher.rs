//! IPC Request Dispatcher and Authentication Session Management
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::lockdown::{LockdownState, PreFlightReport};
use openuwf_protocol::{
    compute_auth_response_mac, AuthConfig, IpcRequest, IpcResponse, OuwfError, PassphraseVerifier,
};

use crate::backend::WriteFilterBackend;
use crate::lockdown::LockdownCoordinator;
use crate::maintenance::MaintenanceRunner;

const MAX_ACTIVE_CHALLENGES: usize = 1024;
const MAX_ACTIVE_TOKENS: usize = 1024;

pub struct IpcDispatcher {
    backend: Arc<dyn WriteFilterBackend>,
    maintenance: Arc<MaintenanceRunner>,
    lockdown: Option<Arc<Mutex<dyn LockdownCoordinator>>>,
    auth_config: AuthConfig,
    configured_verifier: Option<PassphraseVerifier>,
    active_challenges: Mutex<Vec<([u8; 32], u64)>>,
    active_tokens: Mutex<Vec<([u8; 32], u64)>>,
    failed_attempts: Mutex<u32>,
    lockout_until: AtomicU64,
}

impl IpcDispatcher {
    pub fn new(
        backend: Arc<dyn WriteFilterBackend>,
        maintenance: Arc<MaintenanceRunner>,
        auth_config: AuthConfig,
    ) -> Self {
        let configured_verifier = auth_config
            .passphrase_hash
            .as_deref()
            .and_then(|encoded| PassphraseVerifier::parse(encoded).ok());
        Self {
            backend,
            maintenance,
            lockdown: None,
            auth_config,
            configured_verifier,
            active_challenges: Mutex::new(Vec::new()),
            active_tokens: Mutex::new(Vec::new()),
            failed_attempts: Mutex::new(0),
            lockout_until: AtomicU64::new(0),
        }
    }

    /// Configures the expected salted PBKDF2-HMAC-SHA256 verifier for challenge-response auth.
    pub fn with_passphrase_verifier(mut self, verifier: Option<PassphraseVerifier>) -> Self {
        self.configured_verifier = verifier;
        self
    }

    /// Derives and attaches a salted PBKDF2-HMAC-SHA256 verifier from a plaintext passphrase.
    pub fn with_passphrase(
        mut self,
        passphrase: &str,
        salt: [u8; 16],
    ) -> Result<Self, openuwf_protocol::ConfigError> {
        let verifier = PassphraseVerifier::from_passphrase(
            passphrase,
            salt,
            self.auth_config.pbkdf2_iterations,
        )?;
        self.configured_verifier = Some(verifier);
        Ok(self)
    }

    /// Validates whether a previously issued session token is active and unexpired.
    pub fn validate_token(&self, token: &[u8; 32]) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let Ok(mut tokens) = self.active_tokens.lock() else {
            return false;
        };
        tokens.retain(|(_, expiry)| *expiry > now);
        tokens.iter().any(|(stored, _)| Self::ct_eq(stored, token))
    }

    fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub fn with_lockdown(mut self, lockdown: Arc<Mutex<dyn LockdownCoordinator>>) -> Self {
        self.lockdown = Some(lockdown);
        self
    }

    /// Dispatches a request without elevated Administrator bypass privilege.
    pub fn dispatch(&self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        self.dispatch_with_elevation(request, false)
    }

    /// Dispatches a request with an explicit caller elevation verdict from OS token impersonation.
    ///
    /// Privileged operations fail closed unless either:
    /// 1. The request carries a valid `WithSession` session token, OR
    /// 2. `auth_config.allow_elevated_admin_bypass == true` AND `is_elevated_admin == true`.
    pub fn dispatch_with_elevation(
        &self,
        request: &IpcRequest,
        is_elevated_admin: bool,
    ) -> Result<IpcResponse, OuwfError> {
        if let IpcRequest::WithSession {
            session_token,
            request: inner,
        } = request
        {
            if matches!(inner.as_ref(), IpcRequest::WithSession { .. }) {
                return Err(OuwfError::AuthenticationFailed);
            }
            if !self.validate_token(session_token) {
                return Err(OuwfError::AuthenticationFailed);
            }
            return self.dispatch_inner(inner);
        }

        if request.is_privileged() {
            if !(self.auth_config.allow_elevated_admin_bypass && is_elevated_admin) {
                return Err(OuwfError::AuthenticationFailed);
            }
        }

        self.dispatch_inner(request)
    }

    fn dispatch_inner(&self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        match request {
            IpcRequest::WithSession { .. } => Err(OuwfError::AuthenticationFailed),
            IpcRequest::RequestAuthChallenge => self.handle_request_auth_challenge(),
            IpcRequest::AuthResponse {
                challenge_nonce,
                response_mac,
            } => self.handle_auth_response(*challenge_nonce, *response_mac),
            IpcRequest::GetStatus => {
                let status = self.backend.get_status()?;
                Ok(IpcResponse::Status(status))
            }
            IpcRequest::GetOverlayTelemetry => {
                let telemetry = self.backend.get_overlay_telemetry()?;
                Ok(IpcResponse::OverlayTelemetry(telemetry))
            }
            IpcRequest::SetProtection { enable, immediate } => {
                self.backend.set_protection(*enable, *immediate)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::ThawForReboots { count } => {
                self.backend.thaw_for_reboots(*count)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::ProtectVolume { drive_letter } => {
                self.backend.protect_volume(*drive_letter)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::UnprotectVolume { drive_letter } => {
                self.backend.unprotect_volume(*drive_letter)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::CommitFile { file_path } => {
                self.backend.commit_file(file_path)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::AddExclusion { path } => {
                self.backend.add_exclusion(path)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::RemoveExclusion { path } => {
                self.backend.remove_exclusion(path)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::TriggerMaintenance { profile_name } => {
                self.maintenance.trigger_maintenance(profile_name)?;
                Ok(IpcResponse::Success)
            }
            IpcRequest::ApplyLockdownProfile { profile } => {
                if let Some(coord) = &self.lockdown {
                    coord
                        .lock()
                        .map_err(|_| OuwfError::AuthenticationFailed)?
                        .apply_profile(profile.clone())?;
                    Ok(IpcResponse::Success)
                } else {
                    Ok(IpcResponse::Success)
                }
            }
            IpcRequest::ReleaseLockdown { auth_token } => {
                if let Some(coord) = &self.lockdown {
                    coord
                        .lock()
                        .map_err(|_| OuwfError::AuthenticationFailed)?
                        .release(auth_token.as_deref())?;
                    Ok(IpcResponse::Success)
                } else {
                    Ok(IpcResponse::Success)
                }
            }
            IpcRequest::BreakGlassLockdown { secret } => {
                if let Some(coord) = &self.lockdown {
                    coord
                        .lock()
                        .map_err(|_| OuwfError::AuthenticationFailed)?
                        .break_glass(secret)?;
                    Ok(IpcResponse::Success)
                } else {
                    Ok(IpcResponse::Success)
                }
            }
            IpcRequest::QueryLockdownStatus => {
                if let Some(coord) = &self.lockdown {
                    let c = coord.lock().map_err(|_| OuwfError::AuthenticationFailed)?;
                    let state = c.current_state();
                    let profile = c.active_profile();
                    let seconds_remaining = match &state {
                        LockdownState::Locked {
                            expires_at_utc: Some(expires),
                            ..
                        } => {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            if *expires > now {
                                Some(*expires - now)
                            } else {
                                Some(0)
                            }
                        }
                        _ => None,
                    };
                    Ok(IpcResponse::LockdownStatus {
                        state,
                        active_profile: profile,
                        seconds_remaining,
                    })
                } else {
                    Ok(IpcResponse::LockdownStatus {
                        state: LockdownState::Unlocked,
                        active_profile: None,
                        seconds_remaining: None,
                    })
                }
            }
            IpcRequest::CheckPreFlight { profile } => {
                if let Some(coord) = &self.lockdown {
                    let report = coord
                        .lock()
                        .map_err(|_| OuwfError::AuthenticationFailed)?
                        .check_readiness(profile)?;
                    Ok(IpcResponse::PreFlightReport(report))
                } else {
                    let report = PreFlightReport::new(profile.name.clone(), Vec::new(), 0);
                    Ok(IpcResponse::PreFlightReport(report))
                }
            }
        }
    }

    fn unix_now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn record_failed_attempt(&self, failed: &mut u32, now: u64) -> OuwfError {
        *failed += 1;
        if *failed >= self.auth_config.max_failed_attempts {
            self.lockout_until.store(
                now + self.auth_config.lockout_duration_seconds,
                Ordering::SeqCst,
            );
            OuwfError::AccountLockedOut
        } else {
            OuwfError::AuthenticationFailed
        }
    }

    fn handle_request_auth_challenge(&self) -> Result<IpcResponse, OuwfError> {
        let now = Self::unix_now_secs();
        if now < self.lockout_until.load(Ordering::SeqCst) {
            return Err(OuwfError::AccountLockedOut);
        }

        // Fail closed if no valid salted verifier is configured.
        let verifier = self
            .configured_verifier
            .as_ref()
            .ok_or(OuwfError::AuthenticationFailed)?;

        let mut challenge_nonce = [0u8; 32];
        getrandom::getrandom(&mut challenge_nonce).map_err(|_| OuwfError::AuthenticationFailed)?;

        let expiry = now.saturating_add(self.auth_config.challenge_ttl_seconds);
        let mut challenges = self
            .active_challenges
            .lock()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        challenges.retain(|(_, exp)| *exp > now);
        if challenges.len() >= MAX_ACTIVE_CHALLENGES {
            challenges.remove(0);
        }
        challenges.push((challenge_nonce, expiry));

        Ok(IpcResponse::AuthChallenge {
            challenge_nonce,
            salt: verifier.salt,
            iterations: verifier.iterations,
        })
    }

    fn handle_auth_response(
        &self,
        challenge_nonce: [u8; 32],
        response_mac: [u8; 32],
    ) -> Result<IpcResponse, OuwfError> {
        let now = Self::unix_now_secs();

        let mut failed = self
            .failed_attempts
            .lock()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        let lockout = self.lockout_until.load(Ordering::SeqCst);
        if now < lockout {
            return Err(OuwfError::AccountLockedOut);
        }
        if lockout != 0 {
            *failed = 0;
            self.lockout_until.store(0, Ordering::SeqCst);
        }

        // Fail closed when no valid salted verifier is configured.
        let verifier = self
            .configured_verifier
            .as_ref()
            .ok_or(OuwfError::AuthenticationFailed)?;

        // Consume matching active, non-expired challenge nonce (single-use even on failure).
        let challenge_valid = {
            let mut challenges = self
                .active_challenges
                .lock()
                .map_err(|_| OuwfError::AuthenticationFailed)?;
            challenges.retain(|(_, exp)| *exp > now);
            let found_idx = challenges
                .iter()
                .position(|(stored, _)| Self::ct_eq(stored, &challenge_nonce));
            if let Some(idx) = found_idx {
                challenges.remove(idx);
                true
            } else {
                false
            }
        };

        if !challenge_valid {
            return Err(self.record_failed_attempt(&mut failed, now));
        }

        let expected_mac = compute_auth_response_mac(&verifier.derived_key, &challenge_nonce);
        if !Self::ct_eq(&expected_mac, &response_mac) {
            return Err(self.record_failed_attempt(&mut failed, now));
        }

        *failed = 0;
        drop(failed);

        let mut token = [0u8; 32];
        getrandom::getrandom(&mut token).map_err(|_| OuwfError::AuthenticationFailed)?;

        let expiry = now.saturating_add(self.auth_config.session_ttl_seconds);
        let mut tokens = self
            .active_tokens
            .lock()
            .map_err(|_| OuwfError::AuthenticationFailed)?;
        tokens.retain(|(_, exp)| *exp > now);
        if tokens.len() >= MAX_ACTIVE_TOKENS {
            tokens.remove(0);
        }
        tokens.push((token, expiry));

        Ok(IpcResponse::Authenticated {
            session_token: token,
            ttl_seconds: self.auth_config.session_ttl_seconds,
        })
    }
}
