//! Pure-Rust Decoupled WMI Provider for OpenUWF (Spec 08 / ADR-011)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Namespace: root\openuwf
//! HostingModel: Decoupled:Com

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::backend::WriteFilterBackend;
use crate::lockdown::{LockdownCoordinator, PreFlightChecker};
use openuwf_protocol::lockdown::{LockdownProfile, LockdownState};
use openuwf_protocol::{OpenUwfConfig, OuwfError, ServiceConfig};
use openuwf_win32::{
    Win32WmiRegistrar, WmiInvokeResult, WmiObjectPayload, WmiProviderConfig, WmiProviderHandler,
    WmiVariantValue,
};

// WMI Status Codes & HRESULTs
pub const WBEM_S_NO_ERROR: u32 = 0;
pub const WBEM_E_FAILED: u32 = 0x80041001;
pub const WBEM_E_NOT_FOUND: u32 = 0x80041002;
pub const WBEM_E_ACCESS_DENIED: u32 = 0x80041003;
pub const WBEM_E_INVALID_PARAMETER: u32 = 0x80041008;
pub const WBEM_E_INVALID_CLASS: u32 = 0x80041010;
pub const WBEM_E_METHOD_NOT_IMPLEMENTED: u32 = 0x80041055;
pub const WBEM_E_INVALID_METHOD: u32 = 0x8004102E;
pub const UWF_STATUS_SUCCESS: u32 = 0;

#[derive(Debug, Clone, PartialEq)]
pub enum WmiValue {
    String(String),
    Boolean(bool),
    Uint32(u32),
    Uint64(u64),
    StringArray(Vec<String>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct WmiFilterInstance {
    pub id: String,
    pub current_enabled: bool,
    pub next_enabled: bool,
    pub thaw_countdown: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WmiVolumeInstance {
    pub current_session: bool,
    pub drive_letter: String,
    pub volume_name: String,
    pub is_protected: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WmiOverlayInstance {
    pub id: String,
    pub tier1_ram_used_bytes: u64,
    pub tier1_ram_max_bytes: u64,
    pub tier2_disk_used_bytes: u64,
    pub tier2_disk_max_bytes: u64,
    pub warning_threshold_percent: u32,
    pub critical_reboot_threshold_percent: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WmiLockdownInstance {
    pub id: String,
    pub state: String,
    pub active_profile: String,
    pub seconds_remaining: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum WmiInstance {
    Filter(WmiFilterInstance),
    Volume(WmiVolumeInstance),
    Overlay(WmiOverlayInstance),
    Lockdown(WmiLockdownInstance),
}

#[derive(Debug, Clone, PartialEq)]
pub struct WmiMethodResult {
    pub return_value: u32,
    pub out_params: HashMap<String, WmiValue>,
}

impl WmiMethodResult {
    pub fn success() -> Self {
        Self {
            return_value: WBEM_S_NO_ERROR,
            out_params: HashMap::new(),
        }
    }

    pub fn with_return(return_value: u32) -> Self {
        Self {
            return_value,
            out_params: HashMap::new(),
        }
    }
}

/// Central dispatcher for WMI instance queries and method calls.
pub struct OpenUwfWmiDispatcher {
    backend: Arc<dyn WriteFilterBackend>,
    config: OpenUwfConfig,
    lockdown: Option<Arc<Mutex<dyn LockdownCoordinator>>>,
}

impl OpenUwfWmiDispatcher {
    pub fn new(backend: Arc<dyn WriteFilterBackend>, config: OpenUwfConfig) -> Self {
        Self {
            backend,
            config,
            lockdown: None,
        }
    }

    pub fn with_lockdown(mut self, lockdown: Arc<Mutex<dyn LockdownCoordinator>>) -> Self {
        self.lockdown = Some(lockdown);
        self
    }

    pub fn namespace(&self) -> &str {
        &self.config.service.wmi_namespace
    }

    pub fn enumerate_instances(&self, class_name: &str) -> Result<Vec<WmiInstance>, u32> {
        match class_name {
            "UWF_Filter" => {
                let status = self.backend.get_status().map_err(|_| WBEM_E_FAILED)?;
                Ok(vec![WmiInstance::Filter(WmiFilterInstance {
                    id: String::from("UWF_Filter"),
                    current_enabled: status.is_currently_protected,
                    next_enabled: status.is_next_boot_protected,
                    thaw_countdown: status.thaw_reboots_remaining,
                })])
            }
            "UWF_Volume" => {
                let status = self.backend.get_status().map_err(|_| WBEM_E_FAILED)?;
                let mut instances = Vec::with_capacity(status.volumes.len());
                for vol in status.volumes {
                    instances.push(WmiInstance::Volume(WmiVolumeInstance {
                        current_session: true,
                        drive_letter: format!("{}:", vol.drive_letter),
                        volume_name: vol.device_path,
                        is_protected: vol.is_protected,
                    }));
                }
                Ok(instances)
            }
            "UWF_Overlay" => {
                let telemetry = self
                    .backend
                    .get_overlay_telemetry()
                    .map_err(|_| WBEM_E_FAILED)?;
                Ok(vec![WmiInstance::Overlay(WmiOverlayInstance {
                    id: String::from("UWF_Overlay"),
                    tier1_ram_used_bytes: telemetry.tier1_ram_used_bytes,
                    tier1_ram_max_bytes: telemetry.tier1_ram_max_bytes,
                    tier2_disk_used_bytes: telemetry.tier2_disk_used_bytes,
                    tier2_disk_max_bytes: telemetry.tier2_disk_max_bytes,
                    warning_threshold_percent: telemetry.warning_threshold_percent as u32,
                    critical_reboot_threshold_percent: telemetry.critical_threshold_percent as u32,
                })])
            }
            "OpenUWF_Lockdown" => {
                let (state_str, profile_name, remaining) = if let Some(ref coord) = self.lockdown {
                    if let Ok(c) = coord.lock() {
                        let state = c.current_state();
                        let profile = c.active_profile().map(|p| p.name).unwrap_or_default();
                        let seconds = match &state {
                            LockdownState::Locked {
                                expires_at_utc: Some(exp),
                                ..
                            } => {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs();
                                if *exp > now {
                                    (*exp - now) as u32
                                } else {
                                    0
                                }
                            }
                            _ => 0,
                        };
                        let s_str = match &state {
                            LockdownState::Unlocked => "UNLOCKED",
                            LockdownState::Validating { .. } => "VALIDATING",
                            LockdownState::Locked { .. } => "LOCKED",
                            LockdownState::BreakGlass { .. } => "BREAK_GLASS",
                            LockdownState::Terminating { .. } => "TERMINATING",
                        };
                        (s_str.to_string(), profile, seconds)
                    } else {
                        (String::from("UNLOCKED"), String::new(), 0)
                    }
                } else {
                    (String::from("UNLOCKED"), String::new(), 0)
                };

                Ok(vec![WmiInstance::Lockdown(WmiLockdownInstance {
                    id: String::from("OpenUWF_Lockdown"),
                    state: state_str,
                    active_profile: profile_name,
                    seconds_remaining: remaining,
                })])
            }
            _ => Err(WBEM_E_INVALID_CLASS),
        }
    }

    pub fn get_instance(&self, class_name: &str, key: &str) -> Result<WmiInstance, u32> {
        match class_name {
            "UWF_Filter" => {
                if key == "UWF_Filter" || key.is_empty() {
                    let mut list = self.enumerate_instances("UWF_Filter")?;
                    list.pop().ok_or(WBEM_E_NOT_FOUND)
                } else {
                    Err(WBEM_E_NOT_FOUND)
                }
            }
            "UWF_Volume" => {
                let list = self.enumerate_instances("UWF_Volume")?;
                let (expected_session, target_drive) = if key.contains("DriveLetter=") {
                    let mut sess: Option<bool> = None;
                    let mut drive = String::new();
                    for part in key.split(',') {
                        let part = part.trim();
                        if let Some(val) = part.strip_prefix("CurrentSession=") {
                            let parsed = val
                                .trim()
                                .parse::<bool>()
                                .map_err(|_| WBEM_E_INVALID_PARAMETER)?;
                            sess = Some(parsed);
                        } else if let Some(val) = part.strip_prefix("DriveLetter=") {
                            drive = val.trim().trim_matches('"').to_ascii_uppercase();
                        }
                    }
                    (sess, drive)
                } else {
                    (None, key.trim_matches('"').to_ascii_uppercase())
                };

                for inst in list {
                    if let WmiInstance::Volume(ref v) = inst {
                        let session_ok = expected_session.map_or(true, |s| v.current_session == s);
                        if session_ok && v.drive_letter.to_ascii_uppercase() == target_drive {
                            return Ok(inst);
                        }
                    }
                }
                Err(WBEM_E_NOT_FOUND)
            }
            "UWF_Overlay" => {
                if key == "UWF_Overlay" || key.is_empty() {
                    let mut list = self.enumerate_instances("UWF_Overlay")?;
                    list.pop().ok_or(WBEM_E_NOT_FOUND)
                } else {
                    Err(WBEM_E_NOT_FOUND)
                }
            }
            "OpenUWF_Lockdown" => {
                if key == "OpenUWF_Lockdown" || key.is_empty() {
                    let mut list = self.enumerate_instances("OpenUWF_Lockdown")?;
                    list.pop().ok_or(WBEM_E_NOT_FOUND)
                } else {
                    Err(WBEM_E_NOT_FOUND)
                }
            }
            _ => Err(WBEM_E_INVALID_CLASS),
        }
    }

    pub fn execute_method(
        &self,
        class_name: &str,
        method_name: &str,
        params: &HashMap<String, WmiValue>,
    ) -> Result<WmiMethodResult, u32> {
        match class_name {
            "UWF_Filter" => match method_name {
                "Enable" => {
                    self.backend
                        .set_protection(true, false)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "Disable" => {
                    self.backend
                        .set_protection(false, false)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "SetThawReboots" => {
                    let reboot_count = match params.get("RebootCount") {
                        Some(WmiValue::Uint32(val)) => *val,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend
                        .thaw_for_reboots(reboot_count)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "ResetSettings" => {
                    self.backend
                        .set_protection(true, false)
                        .map_err(|_| WBEM_E_FAILED)?;
                    self.backend
                        .thaw_for_reboots(0)
                        .map_err(|_| WBEM_E_FAILED)?;
                    if let Ok(exclusions) = self.backend.get_exclusions() {
                        for path in exclusions {
                            let _ = self.backend.remove_exclusion(&path);
                        }
                    }
                    if let Ok(status) = self.backend.get_status() {
                        for vol in status.volumes.into_iter().filter(|v| v.is_protected) {
                            let _ = self.backend.unprotect_volume(vol.drive_letter);
                        }
                    }
                    let defaults = openuwf_protocol::OverlayConfig::default();
                    self.backend
                        .set_overlay_thresholds(
                            defaults.warning_threshold_percent,
                            defaults.critical_reboot_threshold_percent,
                        )
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "RestartSystem" | "ShutdownSystem" => Ok(WmiMethodResult::success()),
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            "UWF_Volume" => match method_name {
                "Protect" => {
                    let drive = self.extract_drive_letter(params)?;
                    self.backend
                        .protect_volume(drive)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "Unprotect" => {
                    let drive = self.extract_drive_letter(params)?;
                    self.backend
                        .unprotect_volume(drive)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "CommitFile" => {
                    let path = match params.get("FileFullPath") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend.commit_file(path).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "CommitFileDeletion" => {
                    let path = match params.get("FileName") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend
                        .commit_file_deletion(path)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "AddExclusion" => {
                    let path = match params.get("FileName") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend
                        .add_exclusion(path)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "RemoveExclusion" => {
                    let path = match params.get("FileName") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend
                        .remove_exclusion(path)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "GetExclusions" => {
                    let exclusions = self.backend.get_exclusions().map_err(|_| WBEM_E_FAILED)?;
                    let mut out = HashMap::new();
                    out.insert(
                        String::from("ExcludedFiles"),
                        WmiValue::StringArray(exclusions),
                    );
                    Ok(WmiMethodResult {
                        return_value: WBEM_S_NO_ERROR,
                        out_params: out,
                    })
                }
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            "UWF_Overlay" => match method_name {
                "SetWarningThreshold" => {
                    let pct = match params.get("Percentage") {
                        Some(WmiValue::Uint32(v)) if *v <= 100 => *v as u8,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    let telemetry = self
                        .backend
                        .get_overlay_telemetry()
                        .map_err(|_| WBEM_E_FAILED)?;
                    self.backend
                        .set_overlay_thresholds(pct, telemetry.critical_threshold_percent)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "SetCriticalThreshold" => {
                    let pct = match params.get("Percentage") {
                        Some(WmiValue::Uint32(v)) if *v <= 100 => *v as u8,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    let telemetry = self
                        .backend
                        .get_overlay_telemetry()
                        .map_err(|_| WBEM_E_FAILED)?;
                    self.backend
                        .set_overlay_thresholds(telemetry.warning_threshold_percent, pct)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            "OpenUWF_Lockdown" => match method_name {
                "ApplyProfile" => {
                    let payload = match params.get("ProfilePayload") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    let profile = self.parse_lockdown_payload(payload)?;
                    let coord = self.lockdown.as_ref().ok_or(WBEM_E_FAILED)?;
                    coord
                        .lock()
                        .map_err(|_| WBEM_E_FAILED)?
                        .apply_profile(profile)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "ReleaseLockdown" => {
                    let token = match params.get("AuthToken") {
                        Some(WmiValue::String(s)) => Some(s.as_str()),
                        _ => None,
                    };
                    let coord = self.lockdown.as_ref().ok_or(WBEM_E_FAILED)?;
                    coord
                        .lock()
                        .map_err(|_| WBEM_E_FAILED)?
                        .release(token)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "BreakGlass" => {
                    let secret = match params.get("Secret") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    let coord = self.lockdown.as_ref().ok_or(WBEM_E_FAILED)?;
                    coord
                        .lock()
                        .map_err(|_| WBEM_E_FAILED)?
                        .break_glass(secret)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "CheckReadiness" => {
                    let payload = match params.get("ProfilePayload") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    let profile = self.parse_lockdown_payload(payload)?;

                    let report = if let Some(ref coord) = self.lockdown {
                        coord
                            .lock()
                            .map_err(|_| WBEM_E_FAILED)?
                            .check_readiness(&profile)
                            .map_err(|_| WBEM_E_FAILED)?
                    } else {
                        let checker = crate::lockdown::StandardPreFlightChecker::new();
                        checker
                            .check_readiness(&profile)
                            .map_err(|_| WBEM_E_FAILED)?
                    };

                    let json = serde_json::to_string(&report).map_err(|_| WBEM_E_FAILED)?;
                    let mut out = HashMap::new();
                    out.insert(String::from("ReportJson"), WmiValue::String(json));
                    Ok(WmiMethodResult {
                        return_value: WBEM_S_NO_ERROR,
                        out_params: out,
                    })
                }
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            _ => Err(WBEM_E_INVALID_CLASS),
        }
    }

    fn parse_lockdown_payload(&self, payload: &str) -> Result<LockdownProfile, u32> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Err(WBEM_E_INVALID_PARAMETER);
        }
        if trimmed.starts_with('{') {
            return serde_json::from_str::<LockdownProfile>(trimmed)
                .map_err(|_| WBEM_E_INVALID_PARAMETER);
        }
        if trimmed.contains('=') || trimmed.contains('\n') || trimmed.starts_with('[') {
            return toml::from_str::<LockdownProfile>(trimmed)
                .map_err(|_| WBEM_E_INVALID_PARAMETER);
        }
        if let Ok(repo_profile) = crate::config_store::ProfileRepository::load_profile(
            &self.config.service.profiles_dir,
            trimmed,
        ) {
            return Ok(repo_profile);
        }
        Ok(LockdownProfile {
            name: trimmed.to_string(),
            ..LockdownProfile::default()
        })
    }

    fn extract_drive_letter(&self, params: &HashMap<String, WmiValue>) -> Result<char, u32> {
        match params.get("DriveLetter") {
            Some(WmiValue::String(s)) => {
                let trimmed = s.trim();
                let mut chars = trimmed.chars();
                let c = chars.next().ok_or(WBEM_E_INVALID_PARAMETER)?;
                let valid_rest = match chars.next() {
                    None => true,
                    Some(':') => chars.next().is_none(),
                    _ => false,
                };
                if !valid_rest || !c.is_ascii_alphabetic() {
                    return Err(WBEM_E_INVALID_PARAMETER);
                }
                Ok(c.to_ascii_uppercase())
            }
            _ => Err(WBEM_E_INVALID_PARAMETER),
        }
    }
}

fn wmi_value_to_variant(val: WmiValue) -> WmiVariantValue {
    match val {
        WmiValue::String(s) => WmiVariantValue::String(s),
        WmiValue::Boolean(b) => WmiVariantValue::Bool(b),
        WmiValue::Uint32(n) => WmiVariantValue::U32(n),
        WmiValue::Uint64(n) => WmiVariantValue::U64(n),
        WmiValue::StringArray(items) => WmiVariantValue::StringArray(items),
    }
}

fn variant_to_wmi_value(val: &WmiVariantValue) -> WmiValue {
    match val {
        WmiVariantValue::String(s) => WmiValue::String(s.clone()),
        WmiVariantValue::Bool(b) => WmiValue::Boolean(*b),
        WmiVariantValue::U32(n) => WmiValue::Uint32(*n),
        WmiVariantValue::U64(n) => WmiValue::Uint64(*n),
        WmiVariantValue::StringArray(items) => WmiValue::StringArray(items.clone()),
    }
}

fn wmi_instance_to_payload(instance: WmiInstance) -> WmiObjectPayload {
    match instance {
        WmiInstance::Filter(f) => WmiObjectPayload {
            class_name: String::from("UWF_Filter"),
            properties: vec![
                (String::from("Id"), WmiVariantValue::String(f.id)),
                (
                    String::from("CurrentEnabled"),
                    WmiVariantValue::Bool(f.current_enabled),
                ),
                (
                    String::from("NextEnabled"),
                    WmiVariantValue::Bool(f.next_enabled),
                ),
                (
                    String::from("ThawCountdown"),
                    WmiVariantValue::U32(f.thaw_countdown),
                ),
            ],
        },
        WmiInstance::Volume(v) => WmiObjectPayload {
            class_name: String::from("UWF_Volume"),
            properties: vec![
                (
                    String::from("CurrentSession"),
                    WmiVariantValue::Bool(v.current_session),
                ),
                (
                    String::from("DriveLetter"),
                    WmiVariantValue::String(v.drive_letter),
                ),
                (
                    String::from("VolumeName"),
                    WmiVariantValue::String(v.volume_name),
                ),
                (
                    String::from("Protected"),
                    WmiVariantValue::Bool(v.is_protected),
                ),
            ],
        },
        WmiInstance::Overlay(o) => WmiObjectPayload {
            class_name: String::from("UWF_Overlay"),
            properties: vec![
                (String::from("Id"), WmiVariantValue::String(o.id)),
                (
                    String::from("Tier1RamUsedBytes"),
                    WmiVariantValue::U64(o.tier1_ram_used_bytes),
                ),
                (
                    String::from("Tier1RamMaxBytes"),
                    WmiVariantValue::U64(o.tier1_ram_max_bytes),
                ),
                (
                    String::from("Tier2DiskUsedBytes"),
                    WmiVariantValue::U64(o.tier2_disk_used_bytes),
                ),
                (
                    String::from("Tier2DiskMaxBytes"),
                    WmiVariantValue::U64(o.tier2_disk_max_bytes),
                ),
                (
                    String::from("WarningThresholdPercent"),
                    WmiVariantValue::U32(o.warning_threshold_percent),
                ),
                (
                    String::from("CriticalRebootThresholdPercent"),
                    WmiVariantValue::U32(o.critical_reboot_threshold_percent),
                ),
            ],
        },
        WmiInstance::Lockdown(l) => WmiObjectPayload {
            class_name: String::from("OpenUWF_Lockdown"),
            properties: vec![
                (String::from("Id"), WmiVariantValue::String(l.id)),
                (String::from("State"), WmiVariantValue::String(l.state)),
                (
                    String::from("ActiveProfile"),
                    WmiVariantValue::String(l.active_profile),
                ),
                (
                    String::from("SecondsRemaining"),
                    WmiVariantValue::U32(l.seconds_remaining),
                ),
            ],
        },
    }
}

impl WmiProviderHandler for OpenUwfWmiDispatcher {
    fn enumerate_instances(&self, class_name: &str) -> Result<Vec<WmiObjectPayload>, u32> {
        let instances = OpenUwfWmiDispatcher::enumerate_instances(self, class_name)?;
        Ok(instances.into_iter().map(wmi_instance_to_payload).collect())
    }

    fn get_instance(&self, class_name: &str, object_key: &str) -> Result<WmiObjectPayload, u32> {
        let inst = OpenUwfWmiDispatcher::get_instance(self, class_name, object_key)?;
        Ok(wmi_instance_to_payload(inst))
    }

    fn execute_method(
        &self,
        class_name: &str,
        method_name: &str,
        params: &[(String, WmiVariantValue)],
    ) -> Result<WmiInvokeResult, u32> {
        let mut map = HashMap::with_capacity(params.len());
        for (k, v) in params {
            map.insert(k.clone(), variant_to_wmi_value(v));
        }
        let result = OpenUwfWmiDispatcher::execute_method(self, class_name, method_name, &map)?;
        Ok(WmiInvokeResult {
            return_value: result.return_value,
            out_params: result
                .out_params
                .into_iter()
                .map(|(k, v)| (k, wmi_value_to_variant(v)))
                .collect(),
        })
    }
}

/// Registers `OpenUwfWmiDispatcher` with Windows WMI via `IWbemDecoupledRegistrar`.
pub fn register_win32_provider(
    dispatcher: Arc<OpenUwfWmiDispatcher>,
    service: &ServiceConfig,
) -> Result<Win32WmiRegistrar, OuwfError> {
    let cfg = WmiProviderConfig::from_service_config(service)?;
    Win32WmiRegistrar::register(&cfg, dispatcher)
}
