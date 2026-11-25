//! Core OpenUWF Windows Service Orchestrator
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use openuwf_protocol::OpenUwfConfig;

use crate::backend::{MockWriteFilterBackend, NativeMsUwfBackend, WriteFilterBackend};
use crate::dispatcher::IpcDispatcher;
use crate::lockdown::{
    DefaultWorkspaceManager, LockdownCoordinator, PnpPeripheralControlEngine, ProcessSentinel,
    StandardLockdownCoordinator, StandardPreFlightChecker, WfpNetworkContainmentEngine,
    Win32DesktopShellEngine, Win32EnvironmentGuardEngine, WindowsUpdateController,
};
use crate::maintenance::MaintenanceRunner;
use crate::telemetry::UdpTelemetryBeacon;
use crate::wmi::OpenUwfWmiDispatcher;

pub struct OpenUwfService {
    pub config: OpenUwfConfig,
    pub backend: Arc<dyn WriteFilterBackend>,
    pub dispatcher: Arc<IpcDispatcher>,
    pub maintenance: Arc<MaintenanceRunner>,
    pub wmi: Arc<OpenUwfWmiDispatcher>,
    pub lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
    pub beacon: Arc<UdpTelemetryBeacon>,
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

        let coordinator = StandardLockdownCoordinator::new(
            Box::new(WfpNetworkContainmentEngine::new()),
            Box::new(PnpPeripheralControlEngine::new()),
            Box::new(ProcessSentinel::new()),
            Box::new(Win32DesktopShellEngine::new()),
            Box::new(Win32EnvironmentGuardEngine::new()),
            Box::new(DefaultWorkspaceManager::new()),
            Box::new(WindowsUpdateController::new()),
            Box::new(StandardPreFlightChecker::new()),
        );
        let lockdown: Arc<Mutex<dyn LockdownCoordinator>> = Arc::new(Mutex::new(coordinator));

        let dispatcher = Arc::new(
            IpcDispatcher::new(backend.clone(), maintenance.clone(), config.auth.clone())
                .with_lockdown(lockdown.clone()),
        );
        let wmi = Arc::new(
            OpenUwfWmiDispatcher::new(backend.clone(), config.clone())
                .with_lockdown(lockdown.clone()),
        );
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| String::from("OPENUWF-NODE"));
        let beacon = Arc::new(UdpTelemetryBeacon::new(
            config.telemetry.clone(),
            backend.clone(),
            lockdown.clone(),
            hostname,
            config.mtls.listen_address.clone(),
            String::from("00:00:00:00:00:00"),
        ));
        let stop_signal = Arc::new(AtomicBool::new(false));

        Self {
            config,
            backend,
            dispatcher,
            maintenance,
            wmi,
            lockdown,
            beacon,
            stop_signal,
        }
    }

    pub fn stop(&self) {
        self.stop_signal.store(true, Ordering::SeqCst);
    }
}
