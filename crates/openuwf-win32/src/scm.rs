//! Win32 Service Control Manager (SCM) Dispatcher & Console Control Handler Shims
//!
//! Encapsulates `windows_service` FFI macros (`define_windows_service!`, `service_dispatcher`,
//! `service_control_handler`) and `SetConsoleCtrlHandler` inside `openuwf-win32` so
//! `openuwf-service` keeps strict `#![forbid(unsafe_code)]`.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openuwf_protocol::{ConfigError, OuwfError};

#[cfg(not(windows))]
use crate::STATUS_NOT_SUPPORTED;

/// Default Windows SCM registered service name (`Install-OpenUwf.ps1`).
pub const DEFAULT_SERVICE_NAME: &str = "OpenUWFService";
/// Default SCM `StartPending` wait hint (ms).
pub const DEFAULT_SCM_START_WAIT_HINT_MS: u64 = 5_000;
/// Default SCM `StopPending` wait hint (ms).
pub const DEFAULT_SCM_STOP_WAIT_HINT_MS: u64 = 10_000;
/// Default poll interval used when awaiting shutdown stop signals.
pub const DEFAULT_SHUTDOWN_POLL_MS: u64 = 100;

/// Validated configuration governing Windows SCM service registration and status hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmServiceConfig {
    pub service_name: String,
    pub start_wait_hint_ms: u64,
    pub stop_wait_hint_ms: u64,
    pub shutdown_poll_ms: u64,
}

impl Default for ScmServiceConfig {
    fn default() -> Self {
        Self {
            service_name: String::from(DEFAULT_SERVICE_NAME),
            start_wait_hint_ms: DEFAULT_SCM_START_WAIT_HINT_MS,
            stop_wait_hint_ms: DEFAULT_SCM_STOP_WAIT_HINT_MS,
            shutdown_poll_ms: DEFAULT_SHUTDOWN_POLL_MS,
        }
    }
}

impl ScmServiceConfig {
    /// Validates non-empty NUL-free service name, `u32` wait-hint bounds, and non-zero poll interval.
    pub fn validate(&self) -> Result<(), OuwfError> {
        if self.service_name.trim().is_empty() || self.service_name.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "ScmServiceConfig service_name must be non-empty without interior NULs",
            )));
        }
        if self.start_wait_hint_ms == 0 || self.start_wait_hint_ms > u64::from(u32::MAX) {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "ScmServiceConfig start_wait_hint_ms must fit in 1..=u32::MAX",
            )));
        }
        if self.stop_wait_hint_ms == 0 || self.stop_wait_hint_ms > u64::from(u32::MAX) {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "ScmServiceConfig stop_wait_hint_ms must fit in 1..=u32::MAX",
            )));
        }
        if self.shutdown_poll_ms == 0 {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "ScmServiceConfig shutdown_poll_ms must be non-zero",
            )));
        }
        Ok(())
    }
}

/// Returns `true` when a Win32 console control event requires clean service shutdown.
///
/// Covers `CTRL_C_EVENT (0)`, `CTRL_BREAK_EVENT (1)`, `CTRL_CLOSE_EVENT (2)`, and
/// `CTRL_SHUTDOWN_EVENT (6)`, while ignoring interactive user logoff (`CTRL_LOGOFF_EVENT (5)`).
pub fn is_stop_console_ctrl_event(ctrl_type: u32) -> bool {
    matches!(ctrl_type, 0 | 1 | 2 | 6)
}

/// Blocks cleanly in bounded sleep intervals until `stop_signal` transitions to `true`.
pub fn wait_for_stop_signal(stop_signal: &AtomicBool, poll_interval: Duration) {
    let step = poll_interval.max(Duration::from_millis(1));
    while !stop_signal.load(Ordering::SeqCst) {
        std::thread::sleep(step);
    }
}

/// RAII guard installing a Win32 `SetConsoleCtrlHandler` signal hook (`Drop` removes hook).
#[derive(Debug)]
pub struct ConsoleCtrlHookGuard {
    #[cfg(windows)]
    installed: bool,
    #[cfg(not(windows))]
    #[allow(dead_code)]
    _unconstructible: (),
}

impl ConsoleCtrlHookGuard {
    /// Installs a console control handler that sets `stop_signal` on Ctrl+C / Break / Close / Shutdown.
    pub fn install(stop_signal: Arc<AtomicBool>) -> Result<Self, OuwfError> {
        #[cfg(windows)]
        {
            win32_impl::install_console_ctrl_handler(stop_signal)?;
            Ok(Self { installed: true })
        }
        #[cfg(not(windows))]
        {
            let _ = stop_signal;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for ConsoleCtrlHookGuard {
    fn drop(&mut self) {
        if self.installed {
            self.installed = false;
            win32_impl::uninstall_console_ctrl_handler();
        }
    }
}

/// Runs the blocking Windows Service Control Manager (`StartServiceCtrlDispatcherW`) loop.
///
/// Reports `StartPending -> Running -> StopPending -> Stopped`, flips `stop_signal` on SCM
/// `Stop` / `Shutdown` control events, and executes `runner(stop_signal)` on the service thread.
pub fn run_windows_service<F>(
    cfg: &ScmServiceConfig,
    stop_signal: Arc<AtomicBool>,
    runner: F,
) -> Result<(), OuwfError>
where
    F: FnOnce(Arc<AtomicBool>) -> Result<(), OuwfError> + Send + 'static,
{
    cfg.validate()?;
    #[cfg(windows)]
    {
        win32_impl::dispatch_windows_service(cfg, stop_signal, Box::new(runner))
    }
    #[cfg(not(windows))]
    {
        let _ = (stop_signal, runner);
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

#[cfg(windows)]
mod win32_impl {
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use openuwf_protocol::OuwfError;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};
    use windows_sys::core::BOOL;
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    use super::{is_stop_console_ctrl_event, ScmServiceConfig};
    use crate::handle::last_error;
    use crate::win32_error_to_ouwf;

    type BoxedRunner = Box<dyn FnOnce(Arc<AtomicBool>) -> Result<(), OuwfError> + Send + 'static>;

    struct PendingServiceEntry {
        config: ScmServiceConfig,
        stop_signal: Arc<AtomicBool>,
        runner: BoxedRunner,
    }

    static CONSOLE_STOP_SIGNAL: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
    static PENDING_SERVICE: OnceLock<Mutex<Option<PendingServiceEntry>>> = OnceLock::new();

    #[allow(unsafe_code)]
    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
        if is_stop_console_ctrl_event(ctrl_type) {
            if let Some(lock) = CONSOLE_STOP_SIGNAL.get() {
                if let Ok(guard) = lock.lock() {
                    if let Some(stop) = guard.as_ref() {
                        stop.store(true, Ordering::SeqCst);
                        return 1;
                    }
                }
            }
        }
        0
    }

    #[allow(unsafe_code)]
    pub(super) fn install_console_ctrl_handler(
        stop_signal: Arc<AtomicBool>,
    ) -> Result<(), OuwfError> {
        let cell = CONSOLE_STOP_SIGNAL.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = cell.lock() {
            *guard = Some(stop_signal);
        }
        // SAFETY:
        // 1. Invariants: `console_ctrl_handler` uses exact Win32 `PHANDLER_ROUTINE` calling convention.
        // 2. Thread/Token Cleanup: Paired unconditionally with `SetConsoleCtrlHandler(..., 0)` in `ConsoleCtrlHookGuard::drop`.
        // 3. Bounds: Function pointer + scalar `add = 1`.
        // 4. Error Propagation: Zero return inspects `GetLastError()` immediately into `OuwfError`.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
        if ok == 0 {
            Err(win32_error_to_ouwf(last_error()))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn uninstall_console_ctrl_handler() {
        // SAFETY: Matches prior `install_console_ctrl_handler` registration before dropping guard.
        let _ = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 0) };
        if let Some(cell) = CONSOLE_STOP_SIGNAL.get() {
            if let Ok(mut guard) = cell.lock() {
                *guard = None;
            }
        }
    }

    #[allow(unsafe_code)]
    mod ffi_entry {
        use super::{define_windows_service, scm_service_main};

        // SAFETY: `windows_service::define_windows_service!` generates an `extern "system"`
        // wrapper parsing Win32 SCM `argv` pointers and delegating to `scm_service_main`.
        define_windows_service!(inner_openuwf_service_main, scm_service_main);

        pub(super) extern "system" fn ffi_openuwf_service_main(
            num_service_arguments: u32,
            service_arguments: *mut *mut u16,
        ) {
            inner_openuwf_service_main(num_service_arguments, service_arguments);
        }
    }

    fn scm_service_main(_arguments: Vec<OsString>) {
        let pending = PENDING_SERVICE
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|mut g| g.take());
        let Some(entry) = pending else {
            return;
        };

        let stop_for_handler = entry.stop_signal.clone();
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_for_handler.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let Ok(status_handle) =
            service_control_handler::register(&entry.config.service_name, event_handler)
        else {
            return;
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_millis(entry.config.start_wait_hint_ms),
            process_id: None,
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let run_result = (entry.runner)(entry.stop_signal.clone());
        entry.stop_signal.store(true, Ordering::SeqCst);

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_millis(entry.config.stop_wait_hint_ms),
            process_id: None,
        });

        let exit_code = if run_result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        };
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    pub(super) fn dispatch_windows_service(
        cfg: &ScmServiceConfig,
        stop_signal: Arc<AtomicBool>,
        runner: BoxedRunner,
    ) -> Result<(), OuwfError> {
        let slot = PENDING_SERVICE.get_or_init(|| Mutex::new(None));
        {
            let mut guard = slot.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("SCM pending service lock poisoned"))
            })?;
            *guard = Some(PendingServiceEntry {
                config: cfg.clone(),
                stop_signal,
                runner,
            });
        }
        service_dispatcher::start(&cfg.service_name, ffi_entry::ffi_openuwf_service_main)
            .map_err(|e| OuwfError::IpcTransport(format!("Windows SCM dispatcher error: {e}")))
    }
}
