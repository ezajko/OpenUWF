//! Core OpenUWF Windows Service Orchestrator
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use openuwf_protocol::{OpenUwfConfig, ProtectionMode};

use crate::backend::{MockWriteFilterBackend, NativeMsUwfBackend, WriteFilterBackend};
use crate::dispatcher::IpcDispatcher;
use crate::lockdown::{
    DefaultWorkspaceManager, LockdownCoordinator, PnpPeripheralControlEngine, ProcessSentinel,
    StandardLockdownCoordinator, StandardPreFlightChecker, WfpNetworkContainmentEngine,
    Win32DesktopShellEngine, Win32EnvironmentGuardEngine, WindowsUpdateController,
};
use crate::maintenance::MaintenanceRunner;
use crate::telemetry::{KeyedSha256Verifier, MtlsManagementServer, UdpTelemetryBeacon};
use crate::wmi::OpenUwfWmiDispatcher;

pub struct OpenUwfService {
    pub config: OpenUwfConfig,
    pub backend: Arc<dyn WriteFilterBackend>,
    pub dispatcher: Arc<IpcDispatcher>,
    pub maintenance: Arc<MaintenanceRunner>,
    pub wmi: Arc<OpenUwfWmiDispatcher>,
    pub lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
    pub beacon: Arc<UdpTelemetryBeacon>,
    pub fleet_server: Arc<MtlsManagementServer>,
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
        let fleet_key = std::env::var("OUWF_FLEET_KEY")
            .unwrap_or_default()
            .into_bytes();
        let fleet_server = Arc::new(MtlsManagementServer::new(
            config.mtls.clone(),
            config.telemetry.max_replay_skew_seconds,
            Box::new(KeyedSha256Verifier::new(fleet_key)),
            backend.clone(),
            lockdown.clone(),
            beacon.clone(),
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
            fleet_server,
            stop_signal,
        }
    }

    /// Returns the configured operational protection mode (`Uwf` or `DeepFreeze`).
    pub fn protection_mode(&self) -> ProtectionMode {
        self.config.protection_mode
    }

    /// Returns `true` when `DeepFreeze` mode is active with an enabled `ThawSpace` volume.
    pub fn is_thaw_space_active(&self) -> bool {
        self.config.protection_mode == ProtectionMode::DeepFreeze && self.config.thaw_space.enabled
    }

    /// Spawns background UDP beacon and TCP management listener threads when enabled in config.
    pub fn spawn_telemetry_loops(&self) -> Vec<std::thread::JoinHandle<()>> {
        let mut handles = Vec::new();

        if self.config.telemetry.beacon_enabled {
            let beacon = self.beacon.clone();
            let stop = self.stop_signal.clone();
            handles.push(std::thread::spawn(move || beacon.run_loop(&stop)));
        }

        if self.config.mtls.enabled {
            let addr = format!(
                "{}:{}",
                self.config.mtls.listen_address, self.config.mtls.listen_port
            );
            if let Ok(listener) = std::net::TcpListener::bind(&addr) {
                let server = self.fleet_server.clone();
                let stop = self.stop_signal.clone();
                handles.push(std::thread::spawn(move || {
                    server.serve_on_listener(listener, &stop);
                }));
            }
        }

        handles
    }

    pub fn stop(&self) {
        self.stop_signal.store(true, Ordering::SeqCst);
    }
}
