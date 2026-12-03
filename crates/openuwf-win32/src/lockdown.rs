//! Win32 Workstation Lockdown Shims (WFP, PnP/Display, Process/CPUID, SCM/Registry, Shell/Hook)
//!
//! Isolates OS-level enforcement primitives (`FwpmEngineOpen0`, `CM_Disable_DevNode`,
//! `SetDisplayConfig`, `TerminateProcess`, `__cpuid`, `OpenSCManagerW`, `RegSetValueExW`,
//! `EmptyClipboard`, `SetWindowDisplayAffinity`, `SetWindowsHookExW`) behind validated pure Rust
//! wrappers and RAII guards.
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use openuwf_protocol::{ConfigError, OuwfError};

use crate::encode_utf16_null_terminated;
#[cfg(not(windows))]
use crate::STATUS_NOT_SUPPORTED;

/// Default dynamic Windows Filtering Platform (WFP) session display name.
pub const DEFAULT_WFP_SESSION_NAME: &str = "OpenUWF Containment Session";
/// Default BFE rule weight (0..=15) assigned to OpenUWF lockdown filters.
pub const DEFAULT_WFP_FILTER_WEIGHT: u8 = 8;
/// Exit code supplied to `TerminateProcess` when terminating blocked executables.
pub const DEFAULT_TERMINATION_EXIT_CODE: u32 = 1;
/// Windows Idle process PID (protected against termination).
pub const SYSTEM_IDLE_PID: u32 = 0;
/// Windows Kernel System process PID (protected against termination).
pub const SYSTEM_KERNEL_PID: u32 = 4;
/// SCM `SERVICE_DISABLED` start type.
pub const DEFAULT_SERVICE_DISABLED_START_TYPE: u32 = 4;
/// SCM `SERVICE_DEMAND_START` start type restored when clearing containment.
pub const DEFAULT_SERVICE_RESTORE_START_TYPE: u32 = 3;
/// `WDA_NONE` display affinity flag.
pub const DEFAULT_DISPLAY_AFFINITY_NONE: u32 = 0;
/// `WDA_MONITOR` display affinity flag.
pub const DEFAULT_DISPLAY_AFFINITY_MONITOR: u32 = 1;
/// `WDA_EXCLUDEFROMCAPTURE` display affinity flag.
pub const DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE: u32 = 17;

/// Action enforced by a WFP ALE connection filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpFilterAction {
    Block,
    Permit,
}

/// Validated specification for one dynamic WFP outbound connection filter rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterSpec {
    pub name: String,
    pub layer_v6: bool,
    pub action: WfpFilterAction,
    pub remote_ipv4_cidr: Option<(u32, u32)>,
    pub remote_ipv6_cidr: Option<([u8; 16], u8)>,
    pub protocol: Option<u8>,
    pub weight: u8,
}

impl WfpFilterSpec {
    /// Validates rule naming, address-family consistency, and CIDR prefix limits.
    pub fn validate(&self) -> Result<(), OuwfError> {
        if self.name.trim().is_empty() || self.name.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WfpFilterSpec name must be non-empty without interior NULs",
            )));
        }
        if !self.layer_v6 && self.remote_ipv6_cidr.is_some() {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WfpFilterSpec cannot bind IPv6 CIDR onto IPv4 ALE layer",
            )));
        }
        if self.layer_v6 && self.remote_ipv4_cidr.is_some() {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WfpFilterSpec cannot bind IPv4 CIDR onto IPv6 ALE layer",
            )));
        }
        if let Some((_, prefix)) = self.remote_ipv6_cidr {
            if prefix > 128 {
                return Err(OuwfError::Config(ConfigError::InvalidValue(
                    "WfpFilterSpec IPv6 CIDR prefix length must be <= 128",
                )));
            }
        }
        Ok(())
    }
}

/// Thread-safe RAII handle owning a dynamic Windows Filtering Platform (`FwpmEngineOpen0`) session.
#[derive(Debug)]
pub struct WfpSessionHandle {
    #[cfg(windows)]
    handle: std::sync::Mutex<usize>,
    #[cfg(not(windows))]
    #[allow(dead_code)]
    _unconstructible: (),
}

impl WfpSessionHandle {
    /// Opens a dynamic BFE/WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`).
    pub fn open_dynamic(session_name: &str) -> Result<Self, OuwfError> {
        if session_name.trim().is_empty() || session_name.contains('\0') {
            return Err(OuwfError::Config(ConfigError::InvalidValue(
                "WFP session_name must be non-empty without interior NULs",
            )));
        }
        let name_wide = encode_utf16_null_terminated(session_name.trim())?;

        #[cfg(windows)]
        {
            let raw = win32_impl::open_wfp_dynamic_session(name_wide)?;
            Ok(Self {
                handle: std::sync::Mutex::new(raw),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = name_wide;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Installs one validated ALE outbound filter into this dynamic WFP session.
    pub fn add_filter(&self, spec: &WfpFilterSpec) -> Result<u64, OuwfError> {
        spec.validate()?;
        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("WfpSessionHandle lock poisoned"))
            })?;
            win32_impl::add_wfp_filter(*guard, spec)
        }
        #[cfg(not(windows))]
        {
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }

    /// Removes a previously added WFP filter by kernel-assigned `filter_id`.
    pub fn remove_filter(&self, filter_id: u64) -> Result<(), OuwfError> {
        #[cfg(windows)]
        {
            let guard = self.handle.lock().map_err(|_| {
                OuwfError::IpcTransport(String::from("WfpSessionHandle lock poisoned"))
            })?;
            win32_impl::remove_wfp_filter(*guard, filter_id)
        }
        #[cfg(not(windows))]
        {
            let _ = filter_id;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for WfpSessionHandle {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.handle.lock() {
            if *guard != 0 {
                let raw = *guard;
                *guard = 0;
                win32_impl::close_wfp_session(raw);
            }
        }
    }
}

/// Hypervisor presence and vendor signature decoded from x86 CPUID leaves `0x1` & `0x4000_0000`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HypervisorInfo {
    pub hypervisor_present: bool,
    pub vendor_id: String,
}

/// Pure decoder for CPUID leaf `0x1` (`ECX[31]`) and optional leaf `0x4000_0000` (`EBX,ECX,EDX`).
pub fn parse_cpuid_hypervisor_leaf(
    leaf1_ecx: u32,
    leaf4000_0000: Option<[u32; 4]>,
) -> HypervisorInfo {
    let hypervisor_present = (leaf1_ecx & (1 << 31)) != 0;
    if !hypervisor_present {
        return HypervisorInfo::default();
    }
    let vendor_id = match leaf4000_0000 {
        Some([_, ebx, ecx, edx]) => {
            let mut bytes = [0u8; 12];
            bytes[0..4].copy_from_slice(&ebx.to_le_bytes());
            bytes[4..8].copy_from_slice(&ecx.to_le_bytes());
            bytes[8..12].copy_from_slice(&edx.to_le_bytes());
            String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .to_owned()
        }
        None => String::new(),
    };
    HypervisorInfo {
        hypervisor_present,
        vendor_id,
    }
}

/// Queries CPUID hypervisor presence and vendor signature on x86_64 targets.
pub fn detect_hypervisor_cpuid() -> HypervisorInfo {
    #[cfg(target_arch = "x86_64")]
    {
        cpuid_x86_64()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        HypervisorInfo::default()
    }
}

#[cfg(target_arch = "x86_64")]
fn cpuid_x86_64() -> HypervisorInfo {
    let leaf1 = core::arch::x86_64::__cpuid(1);
    let leaf4 = if (leaf1.ecx & (1 << 31)) != 0 {
        let r = core::arch::x86_64::__cpuid(0x4000_0000);
        Some([r.eax, r.ebx, r.ecx, r.edx])
    } else {
        None
    };
    parse_cpuid_hypervisor_leaf(leaf1.ecx, leaf4)
}

fn validate_non_empty_wide(value: &str, field: &'static str) -> Result<Vec<u16>, OuwfError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(OuwfError::Config(ConfigError::InvalidValue(field)));
    }
    encode_utf16_null_terminated(trimmed)
}

/// Enables or disables a PnP device instance via `CM_Locate_DevNodeW` + `CM_Disable_DevNode`/`CM_Enable_DevNode`.
pub fn set_pnp_device_enabled(device_instance_id: &str, enabled: bool) -> Result<(), OuwfError> {
    let id_wide = validate_non_empty_wide(
        device_instance_id,
        "PnP device_instance_id must not be empty",
    )?;
    #[cfg(windows)]
    {
        win32_impl::set_pnp_device_enabled_win32(&id_wide, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (id_wide, enabled);
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Enforces single internal display topology via `SetDisplayConfig`.
pub fn enforce_internal_single_display() -> Result<(), OuwfError> {
    #[cfg(windows)]
    {
        win32_impl::enforce_internal_display_win32()
    }
    #[cfg(not(windows))]
    {
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Terminates a user-mode process by PID via `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess`.
///
/// Rejects protected kernel PIDs (`0` Idle and `4` System) upfront on all targets.
pub fn terminate_process_by_pid(pid: u32, exit_code: u32) -> Result<(), OuwfError> {
    if pid == SYSTEM_IDLE_PID || pid == SYSTEM_KERNEL_PID {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "Refusing to terminate protected Windows system PID (0 or 4)",
        )));
    }
    #[cfg(windows)]
    {
        win32_impl::terminate_process_win32(pid, exit_code)
    }
    #[cfg(not(windows))]
    {
        let _ = exit_code;
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Sets a Windows service start type (`SERVICE_DISABLED` vs `SERVICE_DEMAND_START`) via SCM.
pub fn set_service_start_type(service_name: &str, disabled: bool) -> Result<(), OuwfError> {
    let svc_wide = validate_non_empty_wide(service_name, "Service name must not be empty")?;
    #[cfg(windows)]
    {
        win32_impl::set_service_start_type_win32(&svc_wide, disabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (svc_wide, disabled);
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Writes a `REG_DWORD` value under `HKEY_LOCAL_MACHINE\<subkey>`.
pub fn set_hklm_dword_value(subkey: &str, value_name: &str, data: u32) -> Result<(), OuwfError> {
    let subkey_wide = validate_non_empty_wide(subkey, "Registry subkey must not be empty")?;
    let val_wide = validate_non_empty_wide(value_name, "Registry value_name must not be empty")?;
    #[cfg(windows)]
    {
        win32_impl::set_hklm_dword_win32(&subkey_wide, &val_wide, data)
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey_wide, val_wide, data);
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Deletes a value under `HKEY_LOCAL_MACHINE\<subkey>` (succeeds idempotently if missing).
pub fn delete_hklm_value(subkey: &str, value_name: &str) -> Result<(), OuwfError> {
    let subkey_wide = validate_non_empty_wide(subkey, "Registry subkey must not be empty")?;
    let val_wide = validate_non_empty_wide(value_name, "Registry value_name must not be empty")?;
    #[cfg(windows)]
    {
        win32_impl::delete_hklm_value_win32(&subkey_wide, &val_wide)
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey_wide, val_wide);
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Empties the Win32 desktop clipboard inside an RAII `OpenClipboard`/`CloseClipboard` scope.
pub fn clear_win32_clipboard() -> Result<(), OuwfError> {
    #[cfg(windows)]
    {
        win32_impl::clear_clipboard_win32()
    }
    #[cfg(not(windows))]
    {
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Applies `SetWindowDisplayAffinity` to an existing non-null `HWND` integer handle.
pub fn set_window_display_affinity(hwnd_raw: usize, affinity: u32) -> Result<(), OuwfError> {
    if hwnd_raw == 0 {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "SetWindowDisplayAffinity requires non-zero HWND",
        )));
    }
    if affinity != DEFAULT_DISPLAY_AFFINITY_NONE
        && affinity != DEFAULT_DISPLAY_AFFINITY_MONITOR
        && affinity != DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE
    {
        return Err(OuwfError::Config(ConfigError::InvalidValue(
            "SetWindowDisplayAffinity flag must be WDA_NONE (0), WDA_MONITOR (1), or WDA_EXCLUDEFROMCAPTURE (17)",
        )));
    }
    #[cfg(windows)]
    {
        win32_impl::set_window_display_affinity_win32(hwnd_raw, affinity)
    }
    #[cfg(not(windows))]
    {
        Err(OuwfError::IoctlFailed {
            status: STATUS_NOT_SUPPORTED,
        })
    }
}

/// Pure classifier deciding whether a low-level keyboard hook event (`WH_KEYBOARD_LL`) should be swallowed.
pub fn should_suppress_ll_keystroke(
    vk_code: u32,
    alt_down: bool,
    ctrl_down: bool,
    shift_down: bool,
    win_down: bool,
) -> bool {
    const VK_TAB: u32 = 0x09;
    const VK_ESCAPE: u32 = 0x1B;
    const VK_LWIN: u32 = 0x5B;
    const VK_RWIN: u32 = 0x5C;
    const VK_F4: u32 = 0x73;

    if win_down || vk_code == VK_LWIN || vk_code == VK_RWIN {
        return true;
    }
    if alt_down && (vk_code == VK_TAB || vk_code == VK_F4 || vk_code == VK_ESCAPE) {
        return true;
    }
    if ctrl_down && vk_code == VK_ESCAPE {
        return true;
    }
    let _ = shift_down;
    false
}

/// Thread-safe RAII guard owning a `SetWindowsHookExW(WH_KEYBOARD_LL)` global hook.
#[derive(Debug)]
pub struct LowLevelKeyboardHookGuard {
    #[cfg(windows)]
    hhook: std::sync::Mutex<usize>,
    #[cfg(windows)]
    active_flag: Arc<AtomicBool>,
    #[cfg(not(windows))]
    #[allow(dead_code)]
    _unconstructible: (),
}

impl LowLevelKeyboardHookGuard {
    /// Installs a low-level keyboard hook controlled by `suppress_hotkeys` (`UnhookWindowsHookEx` on `Drop`).
    pub fn install(suppress_hotkeys: Arc<AtomicBool>) -> Result<Self, OuwfError> {
        #[cfg(windows)]
        {
            win32_impl::install_ll_keyboard_hook(suppress_hotkeys)
        }
        #[cfg(not(windows))]
        {
            let _ = suppress_hotkeys;
            Err(OuwfError::IoctlFailed {
                status: STATUS_NOT_SUPPORTED,
            })
        }
    }
}

#[cfg(windows)]
mod win32_impl {
    use core::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    use openuwf_protocol::OuwfError;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Disable_DevNode, CM_Enable_DevNode, CM_Locate_DevNodeW, CM_DISABLE_POLITE,
        CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
    };
    use windows_sys::Win32::Devices::Display::{
        SetDisplayConfig, SDC_APPLY, SDC_TOPOLOGY_INTERNAL,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, HANDLE, HWND, LPARAM, LRESULT, WPARAM,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FWPM_ACTION0,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWP_ACTION_BLOCK,
        FWP_ACTION_PERMIT, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
        FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE,
        SC_MANAGER_ALL_ACCESS, SERVICE_CHANGE_CONFIG, SERVICE_NO_CHANGE,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_CONTROL, VK_LWIN, VK_RWIN, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, SetWindowDisplayAffinity, SetWindowsHookExW, UnhookWindowsHookEx, HHOOK,
        KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, WH_KEYBOARD_LL, WM_KEYDOWN, WM_SYSKEYDOWN,
    };

    use super::{
        should_suppress_ll_keystroke, LowLevelKeyboardHookGuard, WfpFilterAction, WfpFilterSpec,
        DEFAULT_SERVICE_DISABLED_START_TYPE, DEFAULT_SERVICE_RESTORE_START_TYPE,
    };
    use crate::handle::{last_error, OwnedHandle};
    use crate::{encode_utf16_null_terminated, win32_error_to_ouwf};

    static HOOK_SUPPRESS_FLAG: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

    #[allow(unsafe_code)]
    pub(super) fn open_wfp_dynamic_session(mut name_wide: Vec<u16>) -> Result<usize, OuwfError> {
        let mut session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_wide.as_mut_ptr(),
                description: null_mut(),
            },
            ..Default::default()
        };
        let mut engine: HANDLE = null_mut();
        // SAFETY:
        // 1. Invariants: `name_wide` outlives `FwpmEngineOpen0`; `session` has `FWPM_SESSION_FLAG_DYNAMIC`; `engine` is stack storage.
        // 2. Thread/Token Cleanup: Returned handle transfers into `WfpSessionHandle` (`FwpmEngineClose0` on `Drop`).
        // 3. Bounds: Writes one HANDLE into `&mut engine`; optional auth identity is NULL.
        // 4. Error Propagation: Non-zero FWP status maps cleanly into `OuwfError::WmiError`/`IoctlFailed`.
        let status = unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &mut session,
                &mut engine,
            )
        };
        if status != 0 || engine.is_null() {
            return Err(win32_error_to_ouwf(status));
        }
        Ok(engine as usize)
    }

    #[allow(unsafe_code)]
    pub(super) fn close_wfp_session(raw_engine: usize) {
        // SAFETY:
        // 1. Invariants: `raw_engine` was validated non-null from `FwpmEngineOpen0`.
        // 2. Thread/Token Cleanup: Called strictly once on `WfpSessionHandle::drop`.
        // 3. Bounds: Single scalar HANDLE argument.
        // 4. Error Propagation: Drop reclamation cannot fail cleanly.
        let _ = unsafe { FwpmEngineClose0(raw_engine as HANDLE) };
    }

    #[allow(unsafe_code)]
    pub(super) fn add_wfp_filter(
        engine_raw: usize,
        spec: &WfpFilterSpec,
    ) -> Result<u64, OuwfError> {
        let mut name_wide = encode_utf16_null_terminated(spec.name.trim())?;
        let mut v4_mask: FWP_V4_ADDR_AND_MASK;
        let mut v6_mask: FWP_V6_ADDR_AND_MASK;
        let mut conditions = [FWPM_FILTER_CONDITION0::default(); 2];
        let mut cond_count = 0usize;

        if let Some((addr, mask)) = spec.remote_ipv4_cidr {
            v4_mask = FWP_V4_ADDR_AND_MASK { addr, mask };
            conditions[cond_count] = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4_mask,
                    },
                },
            };
            cond_count += 1;
        }
        if let Some((addr, prefix)) = spec.remote_ipv6_cidr {
            v6_mask = FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix,
            };
            conditions[cond_count] = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6_mask,
                    },
                },
            };
            cond_count += 1;
        }
        if let Some(proto) = spec.protocol {
            conditions[cond_count] = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            };
            cond_count += 1;
        }

        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_wide.as_mut_ptr(),
                description: null_mut(),
            },
            layerKey: if spec.layer_v6 {
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            } else {
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
            },
            numFilterConditions: cond_count as u32,
            filterCondition: if cond_count > 0 {
                conditions.as_mut_ptr()
            } else {
                null_mut()
            },
            action: FWPM_ACTION0 {
                r#type: match spec.action {
                    WfpFilterAction::Block => FWP_ACTION_BLOCK,
                    WfpFilterAction::Permit => FWP_ACTION_PERMIT,
                },
                ..Default::default()
            },
            filterKey: GUID::default(),
            subLayerKey: GUID::default(),
            ..Default::default()
        };

        let mut filter_id: u64 = 0;
        // SAFETY:
        // 1. Invariants: `engine_raw` is an active dynamic session handle; `name_wide`, `v4_mask`, `v6_mask`, and `conditions` remain pinned for this call.
        // 2. Thread/Token Cleanup: Dynamic session auto-cleans filters on close; no extra handles created.
        // 3. Bounds: `numFilterConditions` equals initialized slice count (0..=2).
        // 4. Error Propagation: Non-zero status maps immediately into `OuwfError::IoctlFailed`.
        let status =
            unsafe { FwpmFilterAdd0(engine_raw as HANDLE, &filter, null_mut(), &mut filter_id) };
        if status != 0 {
            Err(win32_error_to_ouwf(status))
        } else {
            Ok(filter_id)
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn remove_wfp_filter(engine_raw: usize, filter_id: u64) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: `engine_raw` is a live WFP session handle.
        // 2. Thread/Token Cleanup: Releases BFE filter entry cleanly.
        // 3. Bounds: Scalar HANDLE + `u64` filter ID.
        // 4. Error Propagation: Non-zero status converts cleanly into `OuwfError`.
        let status = unsafe { FwpmFilterDeleteById0(engine_raw as HANDLE, filter_id) };
        if status != 0 {
            Err(win32_error_to_ouwf(status))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn set_pnp_device_enabled_win32(
        id_wide: &[u16],
        enabled: bool,
    ) -> Result<(), OuwfError> {
        let mut devinst: u32 = 0;
        // SAFETY:
        // 1. Invariants: `id_wide` is NUL-terminated UTF-16 device instance ID; `devinst` is initialized stack storage.
        // 2. Thread/Token Cleanup: Scalar DEVINST handle (not kernel HANDLE); no leak possible.
        // 3. Bounds: Writes one `u32` devinst identifier.
        // 4. Error Propagation: Non-zero CONFIGRET immediately maps into `OuwfError::IoctlFailed`.
        let loc_cr =
            unsafe { CM_Locate_DevNodeW(&mut devinst, id_wide.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
        if loc_cr != CR_SUCCESS {
            return Err(OuwfError::IoctlFailed {
                status: 0xC007_0000 | (loc_cr & 0xFFFF),
            });
        }
        // SAFETY:
        // 1. Invariants: `devinst` resolved successfully via `CM_Locate_DevNodeW`.
        // 2. Thread/Token Cleanup: Synchronous cfgmgr32 call; no handles held.
        // 3. Bounds: Scalar `u32` arguments only.
        // 4. Error Propagation: Non-`CR_SUCCESS` return propagates immediately.
        let cr = unsafe {
            if enabled {
                CM_Enable_DevNode(devinst, 0)
            } else {
                CM_Disable_DevNode(devinst, CM_DISABLE_POLITE)
            }
        };
        if cr != CR_SUCCESS {
            return Err(OuwfError::IoctlFailed {
                status: 0xC007_0000 | (cr & 0xFFFF),
            });
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn enforce_internal_display_win32() -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: `SDC_APPLY | SDC_TOPOLOGY_INTERNAL` uses zero path/mode arrays cleanly per MSDN.
        // 2. Thread/Token Cleanup: Synchronous User32 call; no allocations or handles.
        // 3. Bounds: Array element counts are explicitly 0 with NULL pointers.
        // 4. Error Propagation: Non-zero status converts cleanly into `OuwfError`.
        let status =
            unsafe { SetDisplayConfig(0, null(), 0, null(), SDC_APPLY | SDC_TOPOLOGY_INTERNAL) };
        if status != 0 {
            Err(win32_error_to_ouwf(status as u32))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn terminate_process_win32(pid: u32, exit_code: u32) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: Protected PIDs 0/4 were already rejected; opens process with minimal `PROCESS_TERMINATE` right.
        // 2. Thread/Token Cleanup: Wraps returned HANDLE immediately in RAII `OwnedHandle`.
        // 3. Bounds: Scalar arguments only.
        // 4. Error Propagation: Null handle reads `GetLastError()` via `OwnedHandle::from_raw`.
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        let proc_handle = OwnedHandle::from_raw(raw).map_err(win32_error_to_ouwf)?;
        // SAFETY:
        // 1. Invariants: `proc_handle.as_raw()` is an open `PROCESS_TERMINATE` HANDLE.
        // 2. Thread/Token Cleanup: `proc_handle` closes automatically on function return.
        // 3. Bounds: Scalar HANDLE and `u32` exit code.
        // 4. Error Propagation: Zero return inspects `GetLastError()` immediately.
        let ok = unsafe { TerminateProcess(proc_handle.as_raw(), exit_code) };
        if ok == 0 {
            Err(win32_error_to_ouwf(last_error()))
        } else {
            Ok(())
        }
    }

    struct ScHandleGuard(SC_HANDLE);

    impl Drop for ScHandleGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                let h = self.0;
                self.0 = null_mut();
                // SAFETY: `h` is a non-null `SC_HANDLE` opened by `OpenSCManagerW` or `OpenServiceW`.
                let _ = unsafe { CloseServiceHandle(h) };
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn set_service_start_type_win32(
        svc_wide: &[u16],
        disabled: bool,
    ) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: Local machine active SCM database; handle guarded immediately in `ScHandleGuard`.
        // 2. Thread/Token Cleanup: `CloseServiceHandle` runs unconditionally on `Drop`.
        // 3. Bounds: NULL machine/database pointers for local active database.
        // 4. Error Propagation: Null handle reads `GetLastError()` immediately.
        let raw_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
        if raw_scm.is_null() {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let scm = ScHandleGuard(raw_scm);

        // SAFETY:
        // 1. Invariants: `scm.0` is live SCM handle; `svc_wide` is NUL-terminated UTF-16 service name.
        // 2. Thread/Token Cleanup: Service handle guarded by `ScHandleGuard` (`CloseServiceHandle` on Drop).
        // 3. Bounds: Requests minimal `SERVICE_CHANGE_CONFIG` right.
        // 4. Error Propagation: Null handle captures `GetLastError()` cleanly.
        let raw_svc = unsafe { OpenServiceW(scm.0, svc_wide.as_ptr(), SERVICE_CHANGE_CONFIG) };
        if raw_svc.is_null() {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let svc = ScHandleGuard(raw_svc);

        let start_type = if disabled {
            DEFAULT_SERVICE_DISABLED_START_TYPE
        } else {
            DEFAULT_SERVICE_RESTORE_START_TYPE
        };
        // SAFETY:
        // 1. Invariants: `svc.0` holds `SERVICE_CHANGE_CONFIG`; `SERVICE_NO_CHANGE` leaves all other fields untouched.
        // 2. Thread/Token Cleanup: Both `svc` and `scm` drop via RAII guards on exit.
        // 3. Bounds: Optional string/tag pointers are NULL.
        // 4. Error Propagation: Zero return reads `GetLastError()` immediately.
        let ok = unsafe {
            ChangeServiceConfigW(
                svc.0,
                SERVICE_NO_CHANGE,
                start_type,
                SERVICE_NO_CHANGE,
                null(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                null(),
            )
        };
        if ok == 0 {
            Err(win32_error_to_ouwf(last_error()))
        } else {
            Ok(())
        }
    }

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                let k = self.0;
                self.0 = null_mut();
                // SAFETY: `k` is an open `HKEY` acquired from `RegCreateKeyExW` or `RegOpenKeyExW`.
                let _ = unsafe { RegCloseKey(k) };
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn set_hklm_dword_win32(
        subkey_wide: &[u16],
        val_wide: &[u16],
        data: u32,
    ) -> Result<(), OuwfError> {
        let mut hkey: HKEY = null_mut();
        // SAFETY:
        // 1. Invariants: `HKEY_LOCAL_MACHINE` predefined hive; `subkey_wide` is NUL-terminated UTF-16.
        // 2. Thread/Token Cleanup: Opened handle wraps immediately in `RegKeyGuard` (`RegCloseKey` on Drop).
        // 3. Bounds: Writes one `HKEY` handle; non-volatile policy creation.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` maps immediately into `OuwfError`.
        let create_err = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_wide.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if create_err != 0 || hkey.is_null() {
            return Err(win32_error_to_ouwf(create_err));
        }
        let key_guard = RegKeyGuard(hkey);
        let bytes = data.to_le_bytes();
        // SAFETY:
        // 1. Invariants: `key_guard.0` holds `KEY_SET_VALUE`; `val_wide` is NUL-terminated UTF-16.
        // 2. Thread/Token Cleanup: `key_guard` drops unconditionally.
        // 3. Bounds: `bytes.len() == 4` matching `REG_DWORD` exact byte size.
        // 4. Error Propagation: Non-zero `WIN32_ERROR` returns `OuwfError` immediately.
        let set_err = unsafe {
            RegSetValueExW(
                key_guard.0,
                val_wide.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if set_err != 0 {
            Err(win32_error_to_ouwf(set_err))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn delete_hklm_value_win32(
        subkey_wide: &[u16],
        val_wide: &[u16],
    ) -> Result<(), OuwfError> {
        let mut hkey: HKEY = null_mut();
        // SAFETY:
        // 1. Invariants: `subkey_wide` is NUL-terminated UTF-16; `hkey` is initialized stack storage.
        // 2. Thread/Token Cleanup: Wrapped in `RegKeyGuard` (`RegCloseKey` on Drop).
        // 3. Bounds: Writes single `HKEY`.
        // 4. Error Propagation: Missing key (`ERROR_FILE_NOT_FOUND`) treated idempotently cleanly.
        let open_err = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_wide.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_err == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_err != 0 || hkey.is_null() {
            return Err(win32_error_to_ouwf(open_err));
        }
        let key_guard = RegKeyGuard(hkey);
        // SAFETY:
        // 1. Invariants: `key_guard.0` holds `KEY_SET_VALUE`; `val_wide` ends with 0u16.
        // 2. Thread/Token Cleanup: `key_guard` closes cleanly on scope exit.
        // 3. Bounds: Single NUL-terminated wide string pointer.
        // 4. Error Propagation: Missing value treated idempotently; other errors propagate immediately.
        let del_err = unsafe { RegDeleteValueW(key_guard.0, val_wide.as_ptr()) };
        if del_err != 0 && del_err != ERROR_FILE_NOT_FOUND {
            Err(win32_error_to_ouwf(del_err))
        } else {
            Ok(())
        }
    }

    struct ClipboardGuard;

    impl Drop for ClipboardGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: Paired unconditionally with successful `OpenClipboard`.
            let _ = unsafe { CloseClipboard() };
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn clear_clipboard_win32() -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: NULL owner opens clipboard for current task before arming `ClipboardGuard`.
        // 2. Thread/Token Cleanup: `CloseClipboard()` executes deterministically via `Drop`.
        // 3. Bounds: No buffer slices passed.
        // 4. Error Propagation: Zero return inspects `GetLastError()` immediately.
        if unsafe { OpenClipboard(null_mut()) } == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }
        let _guard = ClipboardGuard;
        // SAFETY: Clipboard is exclusively open on current thread until `_guard` drops.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(win32_error_to_ouwf(last_error()));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn set_window_display_affinity_win32(
        hwnd_raw: usize,
        affinity: u32,
    ) -> Result<(), OuwfError> {
        // SAFETY:
        // 1. Invariants: Caller validated non-zero `HWND` and valid `WDA_*` affinity constant.
        // 2. Thread/Token Cleanup: Pure User32 window property setter; no handles owned.
        // 3. Bounds: Scalar HWND + `u32` flag.
        // 4. Error Propagation: Zero return captures `GetLastError()` immediately.
        let ok = unsafe { SetWindowDisplayAffinity(hwnd_raw as HWND, affinity) };
        if ok == 0 {
            Err(win32_error_to_ouwf(last_error()))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn ll_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && lparam != 0 && matches!(wparam as u32, WM_KEYDOWN | WM_SYSKEYDOWN) {
            let active = HOOK_SUPPRESS_FLAG
                .get()
                .and_then(|m| m.lock().ok())
                .and_then(|g| g.as_ref().map(|f| f.load(Ordering::Relaxed)))
                .unwrap_or(false);
            if active {
                // SAFETY: For `WH_KEYBOARD_LL` with `code >= 0`, `lparam` points to `KBDLLHOOKSTRUCT`.
                let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
                let alt_down = (kb.flags & LLKHF_ALTDOWN) != 0;
                // SAFETY: Pure key state queries for modifier keys.
                let (ctrl_down, shift_down, win_down) = unsafe {
                    (
                        GetAsyncKeyState(i32::from(VK_CONTROL)) < 0,
                        GetAsyncKeyState(i32::from(VK_SHIFT)) < 0,
                        GetAsyncKeyState(i32::from(VK_LWIN)) < 0
                            || GetAsyncKeyState(i32::from(VK_RWIN)) < 0,
                    )
                };
                if should_suppress_ll_keystroke(
                    kb.vkCode, alt_down, ctrl_down, shift_down, win_down,
                ) {
                    return 1;
                }
            }
        }
        // SAFETY: Forwards unhandled keystrokes cleanly to next hook in chain.
        unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
    }

    #[allow(unsafe_code)]
    pub(super) fn install_ll_keyboard_hook(
        suppress_hotkeys: Arc<AtomicBool>,
    ) -> Result<LowLevelKeyboardHookGuard, OuwfError> {
        let cell = HOOK_SUPPRESS_FLAG.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = cell.lock() {
            *guard = Some(suppress_hotkeys.clone());
        }
        // SAFETY:
        // 1. Invariants: Installs global `WH_KEYBOARD_LL` callback (`hmod = NULL, dwThreadId = 0`).
        // 2. Thread/Token Cleanup: Non-null `HHOOK` transfers into RAII `LowLevelKeyboardHookGuard` (`UnhookWindowsHookEx` on Drop).
        // 3. Bounds: Valid `HOOKPROC` function pointer cleanly handles `lparam` inside `code >= 0` guard.
        // 4. Error Propagation: Null return captures `GetLastError()` immediately.
        let hhook =
            unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), null_mut(), 0) };
        if hhook.is_null() {
            return Err(win32_error_to_ouwf(last_error()));
        }
        Ok(LowLevelKeyboardHookGuard {
            hhook: Mutex::new(hhook as usize),
            active_flag: suppress_hotkeys,
        })
    }

    impl Drop for LowLevelKeyboardHookGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            self.active_flag.store(false, Ordering::SeqCst);
            if let Ok(mut guard) = self.hhook.lock() {
                if *guard != 0 {
                    let hook = *guard as HHOOK;
                    *guard = 0;
                    // SAFETY: `hook` was validly installed via `SetWindowsHookExW`.
                    let _ = unsafe { UnhookWindowsHookEx(hook) };
                }
            }
        }
    }
}
