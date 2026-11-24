//! Pure-Rust Decoupled WMI Provider for OpenUWF (Spec 08 / ADR-011)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//! Namespace: root\openuwf
//! HostingModel: Decoupled:Com

use std::collections::HashMap;
use std::sync::Arc;

use openuwf_protocol::OpenUwfConfig;
use crate::backend::WriteFilterBackend;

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
pub enum WmiInstance {
    Filter(WmiFilterInstance),
    Volume(WmiVolumeInstance),
    Overlay(WmiOverlayInstance),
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
}

impl OpenUwfWmiDispatcher {
    pub fn new(backend: Arc<dyn WriteFilterBackend>, config: OpenUwfConfig) -> Self {
        Self { backend, config }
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
                let telemetry = self.backend.get_overlay_telemetry().map_err(|_| WBEM_E_FAILED)?;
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
                let target_drive = key.trim_matches('"').to_ascii_uppercase();
                for inst in list {
                    if let WmiInstance::Volume(ref v) = inst {
                        if v.drive_letter.to_ascii_uppercase() == target_drive {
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
                    self.backend.set_protection(true, false).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "Disable" => {
                    self.backend.set_protection(false, false).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "SetThawReboots" => {
                    let reboot_count = match params.get("RebootCount") {
                        Some(WmiValue::Uint32(val)) => *val,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend.thaw_for_reboots(reboot_count).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "ResetSettings" => {
                    self.backend.set_protection(true, false).map_err(|_| WBEM_E_FAILED)?;
                    self.backend.thaw_for_reboots(0).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "RestartSystem" | "ShutdownSystem" => {
                    Ok(WmiMethodResult::success())
                }
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            "UWF_Volume" => match method_name {
                "Protect" => {
                    let drive = self.extract_drive_letter(params)?;
                    self.backend.protect_volume(drive).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "Unprotect" => {
                    let drive = self.extract_drive_letter(params)?;
                    self.backend.unprotect_volume(drive).map_err(|_| WBEM_E_FAILED)?;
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
                    self.backend.commit_file(path).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "AddExclusion" => {
                    let path = match params.get("FileName") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend.add_exclusion(path).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "RemoveExclusion" => {
                    let path = match params.get("FileName") {
                        Some(WmiValue::String(s)) => s,
                        _ => return Err(WBEM_E_INVALID_PARAMETER),
                    };
                    self.backend.remove_exclusion(path).map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                "GetExclusions" => {
                    let exclusions = self.backend.get_exclusions().map_err(|_| WBEM_E_FAILED)?;
                    let mut out = HashMap::new();
                    out.insert(String::from("ExcludedFiles"), WmiValue::StringArray(exclusions));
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
                    let telemetry = self.backend.get_overlay_telemetry().map_err(|_| WBEM_E_FAILED)?;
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
                    let telemetry = self.backend.get_overlay_telemetry().map_err(|_| WBEM_E_FAILED)?;
                    self.backend
                        .set_overlay_thresholds(telemetry.warning_threshold_percent, pct)
                        .map_err(|_| WBEM_E_FAILED)?;
                    Ok(WmiMethodResult::success())
                }
                _ => Err(WBEM_E_INVALID_METHOD),
            },
            _ => Err(WBEM_E_INVALID_CLASS),
        }
    }

    fn extract_drive_letter(&self, params: &HashMap<String, WmiValue>) -> Result<char, u32> {
        match params.get("DriveLetter") {
            Some(WmiValue::String(s)) => {
                s.chars().next().ok_or(WBEM_E_INVALID_PARAMETER)
            }
            _ => Ok('C'), // Default volume C: if omitted
        }
    }
}
