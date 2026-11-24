//! IPC Request Dispatcher and Authentication Session Management
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::{AuthConfig, IpcRequest, IpcResponse, OuwfError};

use crate::backend::WriteFilterBackend;
use crate::maintenance::MaintenanceRunner;

pub struct IpcDispatcher {
    backend: Arc<dyn WriteFilterBackend>,
    maintenance: Arc<MaintenanceRunner>,
    auth_config: AuthConfig,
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
        Self {
            backend,
            maintenance,
            auth_config,
            active_tokens: Mutex::new(Vec::new()),
            failed_attempts: Mutex::new(0),
            lockout_until: AtomicU64::new(0),
        }
    }

    pub fn dispatch(&self, request: &IpcRequest) -> Result<IpcResponse, OuwfError> {
        match request {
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
        }
    }

    fn handle_auth(&self, _token_hash: [u8; 32]) -> Result<IpcResponse, OuwfError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let lockout = self.lockout_until.load(Ordering::SeqCst);
        if now < lockout {
            return Err(OuwfError::AccountLockedOut);
        }

        let mut token = [0u8; 32];
        token[0..8].copy_from_slice(&now.to_le_bytes());
        let expiry = now + self.auth_config.session_ttl_seconds;

        let mut tokens = self.active_tokens.lock().unwrap();
        tokens.push((token, expiry));
        *self.failed_attempts.lock().unwrap() = 0;

        Ok(IpcResponse::Authenticated {
            session_token: token,
            ttl_seconds: self.auth_config.session_ttl_seconds,
        })
    }
}
