//! IPC Request Dispatcher and Authentication Session Management
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::lockdown::{LockdownState, PreFlightReport};
use openuwf_protocol::{AuthConfig, IpcRequest, IpcResponse, OuwfError};
use sha2::{Digest, Sha256};

use crate::backend::WriteFilterBackend;
use crate::lockdown::LockdownCoordinator;
use crate::maintenance::MaintenanceRunner;

pub struct IpcDispatcher {
    backend: Arc<dyn WriteFilterBackend>,
    maintenance: Arc<MaintenanceRunner>,
    lockdown: Option<Arc<Mutex<dyn LockdownCoordinator>>>,
    auth_config: AuthConfig,
    configured_passphrase_hash: Option<[u8; 32]>,
    active_tokens: Mutex<Vec<([u8; 32], u64)>>,
    failed_attempts: Mutex<u32>,
    lockout_until: AtomicU64,
    token_seq: AtomicU64,
}

impl IpcDispatcher {
    pub fn new(
        backend: Arc<dyn WriteFilterBackend>,
        maintenance: Arc<MaintenanceRunner>,
        auth_config: AuthConfig,
    ) -> Self {
        Self {
            backend,
            maintenance,
            lockdown: None,
            auth_config,
            configured_passphrase_hash: None,
            active_tokens: Mutex::new(Vec::new()),
            failed_attempts: Mutex::new(0),
            lockout_until: AtomicU64::new(0),
            token_seq: AtomicU64::new(1),
        }
    }

    /// Configures the expected administrative passphrase digest for challenge/token verification.
    pub fn with_passphrase_hash(mut self, hash: Option<[u8; 32]>) -> Self {
        self.configured_passphrase_hash = hash;
        self
    }

    /// Validates whether a previously issued session token is active and unexpired.
    pub fn validate_token(&self, token: &[u8; 32]) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut tokens = self.active_tokens.lock().unwrap();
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

    pub fn dispatch(&self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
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

        if self.configured_passphrase_hash.is_some() && request.is_privileged() {
            return Err(OuwfError::AuthenticationFailed);
        }

        self.dispatch_inner(request)
    }

    fn dispatch_inner(&self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        match request {
            IpcRequest::WithSession { .. } => Err(OuwfError::AuthenticationFailed),
            IpcRequest::Authenticate { token_hash } => self.handle_auth(*token_hash),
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
            IpcRequest::SetExamMode { .. } => Ok(IpcResponse::Success),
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

    fn handle_auth(&self, token_hash: [u8; 32]) -> Result<IpcResponse, OuwfError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut failed = self.failed_attempts.lock().unwrap();
        let lockout = self.lockout_until.load(Ordering::SeqCst);
        if now < lockout {
            return Err(OuwfError::AccountLockedOut);
        }
        if lockout != 0 {
            *failed = 0;
            self.lockout_until.store(0, Ordering::SeqCst);
        }

        if let Some(expected_hash) = self.configured_passphrase_hash {
            if !Self::ct_eq(&expected_hash, &token_hash) {
                *failed += 1;
                if *failed >= self.auth_config.max_failed_attempts {
                    self.lockout_until.store(
                        now + self.auth_config.lockout_duration_seconds,
                        Ordering::SeqCst,
                    );
                    return Err(OuwfError::AccountLockedOut);
                }
                return Err(OuwfError::AuthenticationFailed);
            }
        }
        *failed = 0;
        drop(failed);

        let seq = self.token_seq.fetch_add(1, Ordering::SeqCst);
        let mut hasher = Sha256::new();
        hasher.update(now.to_le_bytes());
        hasher.update(seq.to_le_bytes());
        hasher.update(token_hash);
        let token: [u8; 32] = hasher.finalize().into();

        let expiry = now + self.auth_config.session_ttl_seconds;
        let mut tokens = self.active_tokens.lock().unwrap();
        tokens.retain(|(_, exp)| *exp > now);
        if tokens.len() >= 1024 {
            tokens.remove(0);
        }
        tokens.push((token, expiry));

        Ok(IpcResponse::Authenticated {
            session_token: token,
            ttl_seconds: self.auth_config.session_ttl_seconds,
        })
    }
}
