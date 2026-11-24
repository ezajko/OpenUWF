//! Core OpenUWF Windows Service Orchestrator
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use openuwf_protocol::OpenUwfConfig;

use crate::backend::{MockWriteFilterBackend, NativeMsUwfBackend, WriteFilterBackend};
use crate::dispatcher::IpcDispatcher;
use crate::maintenance::MaintenanceRunner;
use crate::wmi::OpenUwfWmiDispatcher;

pub struct OpenUwfService {
    pub config: OpenUwfConfig,
    pub backend: Arc<dyn WriteFilterBackend>,
    pub dispatcher: Arc<IpcDispatcher>,
    pub maintenance: Arc<MaintenanceRunner>,
    pub wmi: Arc<OpenUwfWmiDispatcher>,
    pub stop_signal: Arc<AtomicBool>,
}

impl OpenUwfService {
    pub fn new(config: OpenUwfConfig, mock: bool) -> Self {
        let backend: Arc<dyn WriteFilterBackend> = if mock {
            Arc::new(MockWriteFilterBackend::default())
        } else {
            Arc::new(NativeMsUwfBackend::default())
        };

        let maintenance = Arc::new(MaintenanceRunner::new(config.maintenance.clone()));
        let dispatcher = Arc::new(IpcDispatcher::new(
            backend.clone(),
            maintenance.clone(),
            config.auth.clone(),
        ));
        let wmi = Arc::new(OpenUwfWmiDispatcher::new(backend.clone(), config.clone()));
        let stop_signal = Arc::new(AtomicBool::new(false));

        Self {
            config,
            backend,
            dispatcher,
            maintenance,
            wmi,
            stop_signal,
        }
    }

    pub fn stop(&self) {
        self.stop_signal.store(true, Ordering::SeqCst);
    }
}
