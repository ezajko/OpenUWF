//! UI Presentation State & Controller Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::{Arc, Mutex};

use openuwf_protocol::{
    compute_challenge_proof, FilterStatusDto, IpcRequest, IpcResponse, OuwfError,
    OverlayTelemetryDto, MIN_PBKDF2_ITERATIONS,
};

use crate::config::UiConfig;

/// IPC transport contract required by UiController
pub trait IpcTransport: Send + Sync {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard = 0,
    ExclusionsAndCommit = 1,
    Maintenance = 2,
    WorkstationLockdown = 3,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UiState {
    pub authenticated: bool,
    pub session_token: Option<[u8; 32]>,
    pub active_tab: ActiveTab,
    pub status: Option<FilterStatusDto>,
    pub telemetry: Option<OverlayTelemetryDto>,
    pub error_message: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            authenticated: false,
            session_token: None,
            active_tab: ActiveTab::Dashboard,
            status: None,
            telemetry: None,
            error_message: None,
        }
    }
}

impl UiState {
    pub fn is_unlocked(&self) -> bool {
        self.authenticated && self.session_token.is_some()
    }

    pub fn lock(&mut self) {
        self.authenticated = false;
        self.session_token = None;
        self.active_tab = ActiveTab::Dashboard;
        self.status = None;
        self.telemetry = None;
        self.error_message = None;
    }

    pub fn unlock(&mut self, token: [u8; 32]) {
        self.authenticated = true;
        self.session_token = Some(token);
        self.error_message = None;
    }

    pub fn switch_tab(&mut self, tab: ActiveTab) {
        self.active_tab = tab;
    }

    pub fn set_error(&mut self, err: String) {
        self.error_message = Some(err);
    }

    pub fn clear_error(&mut self) {
        self.error_message = None;
    }
}

pub struct UiController {
    pub config: UiConfig,
    pub state: Arc<Mutex<UiState>>,
}

impl UiController {
    pub fn new(config: UiConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(UiState::default())),
        }
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, UiState>, OuwfError> {
        self.state
            .lock()
            .map_err(|_| OuwfError::IpcTransport(String::from("UI state mutex poisoned")))
    }

    fn lock_session_with_error(&self, message: Option<String>) {
        if let Ok(mut state) = self.state.lock() {
            state.lock();
            if let Some(msg) = message {
                state.set_error(msg);
            }
        }
    }

    fn record_error_message(&self, message: String) {
        if let Ok(mut state) = self.state.lock() {
            state.set_error(message);
        }
    }

    pub fn login(
        &self,
        passphrase: &str,
        transport: &mut dyn IpcTransport,
    ) -> Result<(), OuwfError> {
        if passphrase.is_empty() {
            self.lock_session_with_error(Some(String::from("Passphrase cannot be empty")));
            return Err(OuwfError::AuthenticationFailed);
        }

        let (challenge_nonce, salt, iterations) =
            match transport.transact(&IpcRequest::RequestAuthChallenge) {
                Ok(IpcResponse::AuthChallenge {
                    challenge_nonce,
                    salt,
                    iterations,
                }) => (challenge_nonce, salt, iterations),
                Ok(IpcResponse::Error { message, .. }) => {
                    self.lock_session_with_error(Some(message));
                    return Err(OuwfError::AuthenticationFailed);
                }
                Ok(_) => {
                    self.lock_session_with_error(None);
                    return Err(OuwfError::AuthenticationFailed);
                }
                Err(e) => {
                    self.lock_session_with_error(Some(e.to_string()));
                    return Err(e);
                }
            };

        if iterations < MIN_PBKDF2_ITERATIONS {
            self.lock_session_with_error(Some(String::from(
                "Service returned insecure PBKDF2 iteration count",
            )));
            return Err(OuwfError::AuthenticationFailed);
        }

        let response_mac = compute_challenge_proof(passphrase, &challenge_nonce, &salt, iterations);
        match transport.transact(&IpcRequest::AuthResponse {
            challenge_nonce,
            response_mac,
        }) {
            Ok(IpcResponse::Authenticated { session_token, .. }) => {
                let mut state = self.lock_state()?;
                state.unlock(session_token);
                Ok(())
            }
            Ok(IpcResponse::Error { message, .. }) => {
                self.lock_session_with_error(Some(message));
                Err(OuwfError::AuthenticationFailed)
            }
            Ok(_) => {
                self.lock_session_with_error(None);
                Err(OuwfError::AuthenticationFailed)
            }
            Err(e) => {
                self.lock_session_with_error(Some(e.to_string()));
                Err(e)
            }
        }
    }

    pub fn refresh_status(
        &self,
        transport: &mut dyn IpcTransport,
    ) -> Result<FilterStatusDto, OuwfError> {
        match transport.transact(&IpcRequest::GetStatus)? {
            IpcResponse::Status(status) => {
                let mut state = self.lock_state()?;
                state.status = Some(status.clone());
                Ok(status)
            }
            IpcResponse::Error { message, .. } => {
                self.record_error_message(message.clone());
                Err(OuwfError::IpcTransport(message))
            }
            _ => Err(OuwfError::IpcTransport("Invalid response".into())),
        }
    }

    pub fn refresh_telemetry(
        &self,
        transport: &mut dyn IpcTransport,
    ) -> Result<OverlayTelemetryDto, OuwfError> {
        match transport.transact(&IpcRequest::GetOverlayTelemetry)? {
            IpcResponse::OverlayTelemetry(telemetry) => {
                let mut state = self.lock_state()?;
                state.telemetry = Some(telemetry.clone());
                Ok(telemetry)
            }
            IpcResponse::Error { message, .. } => {
                self.record_error_message(message.clone());
                Err(OuwfError::IpcTransport(message))
            }
            _ => Err(OuwfError::IpcTransport("Invalid response".into())),
        }
    }

    fn wrap_privileged(&self, req: IpcRequest) -> Result<IpcRequest, OuwfError> {
        let token = self.lock_state()?.session_token;
        Ok(match token {
            Some(session_token) if req.is_privileged() => IpcRequest::WithSession {
                session_token,
                request: Box::new(req),
            },
            _ => req,
        })
    }

    pub fn set_protection(
        &self,
        enable: bool,
        immediate: bool,
        transport: &mut dyn IpcTransport,
    ) -> Result<(), OuwfError> {
        let req = self.wrap_privileged(IpcRequest::SetProtection { enable, immediate })?;
        match transport.transact(&req)? {
            IpcResponse::Success => {
                self.refresh_status(transport)?;
                Ok(())
            }
            IpcResponse::Error { message, .. } => {
                self.record_error_message(message.clone());
                Err(OuwfError::IpcTransport(message))
            }
            _ => Err(OuwfError::IpcTransport("Invalid response".into())),
        }
    }

    pub fn thaw_for_reboots(
        &self,
        count: u32,
        transport: &mut dyn IpcTransport,
    ) -> Result<(), OuwfError> {
        let req = self.wrap_privileged(IpcRequest::ThawForReboots { count })?;
        match transport.transact(&req)? {
            IpcResponse::Success => {
                self.refresh_status(transport)?;
                Ok(())
            }
            IpcResponse::Error { message, .. } => {
                self.record_error_message(message.clone());
                Err(OuwfError::IpcTransport(message))
            }
            _ => Err(OuwfError::IpcTransport("Invalid response".into())),
        }
    }

    pub fn commit_file(
        &self,
        path: &str,
        transport: &mut dyn IpcTransport,
    ) -> Result<(), OuwfError> {
        let req = self.wrap_privileged(IpcRequest::CommitFile {
            file_path: path.to_string(),
        })?;
        match transport.transact(&req)? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error { message, .. } => {
                self.record_error_message(message.clone());
                Err(OuwfError::IpcTransport(message))
            }
            _ => Err(OuwfError::IpcTransport("Invalid response".into())),
        }
    }
}
