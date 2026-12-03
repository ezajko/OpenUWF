//! Core OpenUWF Windows Service Orchestrator
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use openuwf_protocol::{
    expand_system_path, OpenUwfConfig, OuwfError, PassphraseVerifier, ProtectionMode,
};

use crate::backend::{
    DriverIoctlTransport, MockWriteFilterBackend, NativeMsUwfBackend, OpenUwfDriverBackend,
    Win32DriverIoctlTransport, WriteFilterBackend,
};
use crate::dispatcher::IpcDispatcher;
use crate::lockdown::{
    DefaultWorkspaceManager, LockdownCoordinator, PnpPeripheralControlEngine, ProcessSentinel,
    StandardLockdownCoordinator, StandardPreFlightChecker, WfpNetworkContainmentEngine,
    Win32DesktopShellEngine, Win32EnvironmentGuardEngine, WindowsUpdateController,
};
use crate::maintenance::MaintenanceRunner;
use crate::telemetry::{KeyedSha256Verifier, MtlsManagementServer, UdpTelemetryBeacon};
use crate::thaw_space::{
    extract_drive_letter, MockThawSpaceManager, ThawSpaceManager, ThawSpaceState,
    Win32ThawSpaceManager,
};
use crate::wmi::OpenUwfWmiDispatcher;

/// Selects which `WriteFilterBackend` implementation backs an `OpenUwfService` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceBackendKind {
    Mock,
    Driver,
    NativeMsUwf,
}

pub struct OpenUwfService {
    pub config: OpenUwfConfig,
    pub backend: Arc<dyn WriteFilterBackend>,
    pub dispatcher: Arc<IpcDispatcher>,
    pub maintenance: Arc<MaintenanceRunner>,
    pub wmi: Arc<OpenUwfWmiDispatcher>,
    pub lockdown: Arc<Mutex<dyn LockdownCoordinator>>,
    pub beacon: Arc<UdpTelemetryBeacon>,
    pub fleet_server: Arc<MtlsManagementServer>,
    pub thaw_space: Arc<dyn ThawSpaceManager>,
    pub stop_signal: Arc<AtomicBool>,
}

impl OpenUwfService {
    pub fn new(config: OpenUwfConfig, mock: bool) -> Self {
        let backend: Arc<dyn WriteFilterBackend> = if mock {
            Arc::new(MockWriteFilterBackend::default())
        } else {
            Arc::new(NativeMsUwfBackend::default())
        };
        Self::build_with_backend(config, backend, mock)
    }

    pub fn new_with_backend(
        config: OpenUwfConfig,
        backend_kind: ServiceBackendKind,
        driver_transport: Option<Arc<dyn DriverIoctlTransport>>,
    ) -> Result<Self, OuwfError> {
        let (backend, use_mock_thaw): (Arc<dyn WriteFilterBackend>, bool) = match backend_kind {
            ServiceBackendKind::Mock => (Arc::new(MockWriteFilterBackend::default()), true),
            ServiceBackendKind::NativeMsUwf => (Arc::new(NativeMsUwfBackend::default()), false),
            ServiceBackendKind::Driver => {
                let transport = driver_transport.ok_or_else(|| {
                    OuwfError::IpcTransport(String::from(
                        "Driver backend selected without an active DriverIoctlTransport",
                    ))
                })?;
                let driver_backend = OpenUwfDriverBackend::new(transport).with_thresholds(
                    config.overlay.warning_threshold_percent,
                    config.overlay.critical_reboot_threshold_percent,
                )?;
                (Arc::new(driver_backend), false)
            }
        };
        Ok(Self::build_with_backend(config, backend, use_mock_thaw))
    }

    /// Initializes `OpenUwfService` wired to `OpenUwfDriverBackend` via the default Win32 IOCTL transport.
    pub fn new_win32_driver(config: OpenUwfConfig) -> Result<Self, OuwfError> {
        let transport = Win32DriverIoctlTransport::from_service_config(&config.service)?;
        Self::new_with_backend(
            config,
            ServiceBackendKind::Driver,
            Some(Arc::new(transport)),
        )
    }

    fn build_with_backend(
        config: OpenUwfConfig,
        backend: Arc<dyn WriteFilterBackend>,
        mock_thaw: bool,
    ) -> Self {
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

        let verifier = config
            .auth
            .passphrase_hash
            .as_deref()
            .and_then(|encoded| PassphraseVerifier::parse(encoded).ok());
        let dispatcher = Arc::new(
            IpcDispatcher::new(backend.clone(), maintenance.clone(), config.auth.clone())
                .with_passphrase_verifier(verifier)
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
        let fleet_server = Arc::new(
            MtlsManagementServer::new(
                config.mtls.clone(),
                config.telemetry.max_replay_skew_seconds,
                Box::new(KeyedSha256Verifier::new(fleet_key)),
                backend.clone(),
                lockdown.clone(),
                beacon.clone(),
            )
            .with_replay_limits(
                config.telemetry.max_replay_skew_seconds,
                config.telemetry.max_future_skew_seconds,
                config.telemetry.max_tracked_nonces,
            )
            .with_max_frame_bytes(config.service.max_frame_size_bytes as usize),
        );
        let thaw_space: Arc<dyn ThawSpaceManager> = if mock_thaw {
            Arc::new(MockThawSpaceManager::default())
        } else {
            Arc::new(Win32ThawSpaceManager)
        };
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
            thaw_space,
            stop_signal,
        }
    }

    /// Provisions and attaches `ThawSpace` when `DeepFreeze` mode is active, and registers
    /// backing `.vhdx` extents as passthrough when stored on a protected volume (Spec 11).
    pub fn prepare_thaw_space(&self) -> Result<ThawSpaceState, OuwfError> {
        if !self.is_thaw_space_active() {
            return Ok(ThawSpaceState::Disabled);
        }
        self.config.thaw_space.validate()?;
        self.thaw_space.provision(&self.config.thaw_space)?;
        if !self.config.thaw_space.auto_mount {
            return self.thaw_space.status(&self.config.thaw_space);
        }
        let extents = self.thaw_space.attach(&self.config.thaw_space)?;

        let expanded_vhdx = expand_system_path(&self.config.thaw_space.vhdx_path);
        if let Some(host_drive) = extract_drive_letter(&expanded_vhdx) {
            let status = self.backend.get_status()?;
            let host_is_protected = status
                .volumes
                .iter()
                .any(|v| v.drive_letter == host_drive && v.is_protected);
            if host_is_protected {
                for ext in &extents {
                    self.backend.add_passthrough_extent(
                        host_drive,
                        ext.starting_lba,
                        ext.sector_count,
                    )?;
                }
            }
        }
        let _ = self
            .backend
            .unprotect_volume(self.config.thaw_space.drive_letter);
        self.thaw_space.status(&self.config.thaw_space)
    }

    /// Applies `config.lockdown.default_profile` on service startup when `auto_apply_on_boot` is set.
    pub fn apply_startup_lockdown(&self) -> Result<bool, OuwfError> {
        if !self.config.lockdown.auto_apply_on_boot {
            return Ok(false);
        }
        let profile = crate::config_store::ProfileRepository::load_profile(
            &self.config.service.profiles_dir,
            &self.config.lockdown.default_profile,
        )?;
        self.lockdown
            .lock()
            .map_err(|_| OuwfError::AuthenticationFailed)?
            .apply_profile(profile)?;
        Ok(true)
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

        if self.config.mtls.enabled
            && self.config.mtls.transport_mode
                != openuwf_protocol::config::FleetTransportMode::Disabled
        {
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
