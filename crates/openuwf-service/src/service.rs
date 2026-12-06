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
    ipc_active: AtomicBool,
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
        let ipc_active = AtomicBool::new(false);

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
            ipc_active,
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

    /// Spawns background Admin + Telemetry Named Pipe accept loops on Windows (no-op on non-Windows).
    ///
    /// Pre-creates both SDDL-protected pipe instances before returning so local clients (`ouwfctl`,
    /// Session 1 UI) can connect immediately once this call succeeds.
    pub fn spawn_ipc_loops(&self) -> Result<Vec<std::thread::JoinHandle<()>>, OuwfError> {
        #[cfg(windows)]
        {
            use crate::ipc_server::{IpcEndpointRole, IpcPipeServer};

            let max_frame = self.config.service.max_frame_size_bytes;
            let endpoints = [
                (
                    IpcPipeServer::new(self.dispatcher.clone(), IpcEndpointRole::Admin, max_frame),
                    "openuwf-ipc-admin",
                ),
                (
                    IpcPipeServer::new(
                        self.dispatcher.clone(),
                        IpcEndpointRole::Telemetry,
                        max_frame,
                    ),
                    "openuwf-ipc-telemetry",
                ),
            ];

            let mut prepared = Vec::with_capacity(endpoints.len());
            for (server, thread_name) in endpoints {
                let listener = server.new_win32_listener(&self.config.service)?;
                let instance = listener.create_instance()?;
                prepared.push((server, instance, thread_name));
            }

            self.ipc_active.store(true, Ordering::SeqCst);
            let mut handles = Vec::with_capacity(prepared.len());
            for (server, instance, thread_name) in prepared {
                let stop = self.stop_signal.clone();
                let handle = std::thread::Builder::new()
                    .name(String::from(thread_name))
                    .spawn(move || {
                        server.run_win32_loop(&instance, &stop);
                    })
                    .map_err(|e| {
                        OuwfError::IpcTransport(format!(
                            "Failed to spawn IPC accept thread {thread_name}: {e}"
                        ))
                    })?;
                handles.push(handle);
            }
            Ok(handles)
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    /// Registers the decoupled WMI COM provider (`OpenUwfWmiProvider`) on Windows (`Ok(None)` on non-Windows).
    pub fn register_win32_wmi(
        &self,
    ) -> Result<Option<openuwf_win32::Win32WmiRegistrar>, OuwfError> {
        #[cfg(windows)]
        {
            crate::wmi::register_win32_provider(self.wmi.clone(), &self.config.service).map(Some)
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    #[cfg(windows)]
    fn wake_ipc_listeners(&self) {
        let retry_ms = openuwf_win32::DEFAULT_PIPE_CONNECT_RETRY_MS;
        let wake_timeout_ms = (retry_ms.saturating_mul(2)).clamp(20, 250) as u32;
        for pipe_path in [
            &self.config.service.pipe_name,
            &self.config.service.telemetry_pipe_name,
        ] {
            let cfg = openuwf_win32::NamedPipeClientConfig {
                pipe_path: pipe_path.clone(),
                timeout_ms: wake_timeout_ms,
                retry_backoff_ms: retry_ms.min(20),
            };
            let _ = openuwf_win32::Win32NamedPipeClient::connect(&cfg);
        }
    }

    pub fn stop(&self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        if self.ipc_active.swap(false, Ordering::SeqCst) {
            #[cfg(windows)]
            self.wake_ipc_listeners();
        }
    }
}
