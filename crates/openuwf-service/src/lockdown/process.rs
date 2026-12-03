//! Process Sentinel & Execution Containment Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Enforces allowlist/denylist process creation policies, anti-virtualization
//! containment (WSL2/Hyper-V/VMware suppression), and kiosk application watchdog auto-respawn.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{
    ExecutionContainmentMode, ExecutionPolicy, MonitoredBinary, SessionViolation,
};

use super::traits::ProcessSentinelEngine;

/// Known virtualization, hypervisor, and sandbox executable names.
pub const VIRTUALIZATION_BINARIES: &[&str] = &[
    "vmwp.exe",                 // Hyper-V Virtual Machine Worker Process
    "wsl.exe",                  // Windows Subsystem for Linux Launcher
    "wslhost.exe",              // WSL Host Process
    "vmmem",                    // WSL2 / Hyper-V VM Memory Container
    "vmmemWSL",                 // WSL2 Specific Memory Container
    "WindowsSandboxClient.exe", // Windows Sandbox Client
    "WindowsSandbox.exe",       // Windows Sandbox Host
    "VirtualBoxVM.exe",         // Oracle VirtualBox VM Process
    "VBoxHeadless.exe",         // Oracle VirtualBox Headless Process
    "vmware-vmx.exe",           // VMware Workstation VM Execution Engine
    "vmware.exe",               // VMware Workstation UI
    "qemu-system-x86_64.exe",   // QEMU x86_64 Emulator
];

/// Essential Windows OS subsystem binaries that must never be terminated.
pub const CRITICAL_OS_BINARIES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "OpenUWFService.exe",
    "ouwfctl.exe",
    "OpenUWF-UI.exe",
];

/// Information regarding an intercepted process creation or active process check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEvaluationRecord {
    pub process_name: String,
    pub executable_path: Option<String>,
    pub sha256_hash: Option<String>,
    pub is_permitted: bool,
    pub termination_reason: Option<String>,
}

/// Status of the Process Sentinel engine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessSentinelStatus {
    pub is_active: bool,
    pub mode: ExecutionContainmentMode,
    pub block_virtualization: bool,
    pub monitored_binaries_count: usize,
    pub terminated_count: usize,
    pub kiosk_primary_binary: Option<String>,
}

/// Concrete implementation of the Process Sentinel engine.
pub struct ProcessSentinel {
    policy: Mutex<Option<ExecutionPolicy>>,
    violations: Mutex<Vec<SessionViolation>>,
    terminated_records: Mutex<Vec<ProcessEvaluationRecord>>,
    last_kiosk_exit_time_ms: Mutex<Option<u64>>,
}

impl Default for ProcessSentinel {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSentinel {
    pub fn new() -> Self {
        Self {
            policy: Mutex::new(None),
            violations: Mutex::new(Vec::new()),
            terminated_records: Mutex::new(Vec::new()),
            last_kiosk_exit_time_ms: Mutex::new(None),
        }
    }

    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Queries the live operational status of the Process Sentinel.
    pub fn query_status(&self) -> ProcessSentinelStatus {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let terminated = super::lock_unpoisoned(&self.terminated_records);

        match &*policy_guard {
            Some(p) => ProcessSentinelStatus {
                is_active: p.mode != ExecutionContainmentMode::Disabled,
                mode: p.mode,
                block_virtualization: p.block_virtualization,
                monitored_binaries_count: p.binaries.len(),
                terminated_count: terminated.len(),
                kiosk_primary_binary: p.kiosk_primary_binary.clone(),
            },
            None => ProcessSentinelStatus::default(),
        }
    }

    /// Evaluates whether an executable process is permitted to launch or continue running.
    pub fn evaluate_process(
        &self,
        process_name: &str,
        executable_path: Option<&str>,
        sha256_hash: Option<&str>,
    ) -> bool {
        let name_lower = process_name.to_lowercase();

        // 1. Critical OS Subsystem Whitelist (Always Permitted to prevent BSOD/system lockup)
        for &os_bin in CRITICAL_OS_BINARIES {
            if name_lower == os_bin.to_lowercase() {
                return true;
            }
        }

        let policy_guard = super::lock_unpoisoned(&self.policy);
        let policy = match &*policy_guard {
            Some(p) => p,
            None => return true, // Inactive sentinel permits all non-critical processes
        };

        // 2. Anti-Virtualization & Sandbox Containment Check
        if policy.block_virtualization {
            for &vm_bin in VIRTUALIZATION_BINARIES {
                if name_lower == vm_bin.to_lowercase() {
                    self.record_termination(
                        process_name,
                        executable_path,
                        sha256_hash,
                        "TERMINATE_VIRTUALIZATION",
                        format!(
                            "Virtualization / sandbox process detected and terminated: '{}'",
                            process_name
                        ),
                    );
                    return false;
                }
            }
        }

        // 3. Execution Mode Enforcement
        match policy.mode {
            ExecutionContainmentMode::Disabled => true,
            ExecutionContainmentMode::AllowlistOnly => {
                let is_allowed = policy
                    .binaries
                    .iter()
                    .any(|b| Self::binary_matches(b, &name_lower, executable_path, sha256_hash));

                if !is_allowed {
                    self.record_termination(
                        process_name,
                        executable_path,
                        sha256_hash,
                        "TERMINATE_UNLISTED_PROCESS",
                        format!("Non-allowlisted executable terminated: '{}'", process_name),
                    );
                    false
                } else {
                    true
                }
            }
            ExecutionContainmentMode::Denylist => {
                let is_denied = policy
                    .binaries
                    .iter()
                    .any(|b| Self::binary_matches(b, &name_lower, executable_path, sha256_hash));

                if is_denied {
                    self.record_termination(
                        process_name,
                        executable_path,
                        sha256_hash,
                        "TERMINATE_DENYLISTED_PROCESS",
                        format!("Denylisted executable terminated: '{}'", process_name),
                    );
                    false
                } else {
                    true
                }
            }
        }
    }

    /// Evaluates whether the primary kiosk application needs to be respawned.
    pub fn check_kiosk_respawn(
        &self,
        running_processes: &[&str],
        current_time_ms: u64,
    ) -> Option<String> {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let policy = policy_guard.as_ref()?;

        if !policy.auto_respawn_kiosk {
            return None;
        }

        let target_binary = policy.kiosk_primary_binary.as_ref()?;
        let target_lower = target_binary.to_lowercase();

        let is_running = running_processes
            .iter()
            .any(|&p| p.to_lowercase() == target_lower);

        let mut last_exit = super::lock_unpoisoned(&self.last_kiosk_exit_time_ms);

        if is_running {
            *last_exit = None;
            None
        } else {
            // Process is not running
            match *last_exit {
                Some(exit_time) => {
                    if current_time_ms.saturating_sub(exit_time) >= policy.respawn_delay_ms as u64 {
                        // Reset timer and signal respawn
                        *last_exit = Some(current_time_ms);
                        Some(target_binary.clone())
                    } else {
                        None // Still within delay window
                    }
                }
                None => {
                    // Record first detection of exit
                    *last_exit = Some(current_time_ms);
                    None
                }
            }
        }
    }

    /// Retrieves all security violations recorded by the process sentinel.
    pub fn violations(&self) -> Vec<SessionViolation> {
        super::lock_unpoisoned(&self.violations).clone()
    }

    /// Retrieves all recorded process terminations.
    pub fn terminated_records(&self) -> Vec<ProcessEvaluationRecord> {
        super::lock_unpoisoned(&self.terminated_records).clone()
    }

    /// Terminates a disallowed user-mode PID via `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess`.
    pub fn terminate_live_pid(&self, pid: u32) -> Result<(), openuwf_protocol::OuwfError> {
        openuwf_win32::terminate_process_by_pid(pid, openuwf_win32::DEFAULT_TERMINATION_EXIT_CODE)
    }

    /// Queries x86 CPUID hypervisor presence and vendor ID via `openuwf-win32`.
    pub fn detect_live_hypervisor(&self) -> openuwf_win32::HypervisorInfo {
        openuwf_win32::detect_hypervisor_cpuid()
    }

    fn record_termination(
        &self,
        process_name: &str,
        executable_path: Option<&str>,
        sha256_hash: Option<&str>,
        action: &str,
        details: String,
    ) {
        super::lock_unpoisoned(&self.violations).push(SessionViolation {
            timestamp_utc: Self::current_timestamp(),
            subdomain: String::from("Execution"),
            target: process_name.to_string(),
            action_taken: action.to_string(),
            details: details.clone(),
        });

        super::lock_unpoisoned(&self.terminated_records).push(ProcessEvaluationRecord {
            process_name: process_name.to_string(),
            executable_path: executable_path.map(|p| p.to_string()),
            sha256_hash: sha256_hash.map(|h| h.to_string()),
            is_permitted: false,
            termination_reason: Some(details),
        });
    }

    fn binary_matches(
        monitored: &MonitoredBinary,
        process_name_lower: &str,
        executable_path: Option<&str>,
        sha256_hash: Option<&str>,
    ) -> bool {
        // 1. Binary name matching
        if monitored.executable_name.to_lowercase() != process_name_lower {
            return false;
        }

        // 2. Path pattern matching (if specified, actual path must be present and match)
        if let Some(expected_pattern) = &monitored.path_pattern {
            let Some(actual_path) = executable_path else {
                return false;
            };
            let pat_upper = expected_pattern.to_uppercase();
            let act_upper = actual_path.to_uppercase();
            if pat_upper.ends_with('*') {
                let prefix = &pat_upper[..pat_upper.len() - 1];
                if !act_upper.starts_with(prefix) {
                    return false;
                }
            } else if !act_upper.contains(&pat_upper) {
                return false;
            }
        }

        // 3. SHA-256 binary hash matching (if specified, actual hash must be present and match)
        if let Some(expected_hash) = &monitored.expected_sha256 {
            let Some(actual_hash) = sha256_hash else {
                return false;
            };
            if !expected_hash.eq_ignore_ascii_case(actual_hash) {
                return false;
            }
        }

        true
    }
}

impl ProcessSentinelEngine for ProcessSentinel {
    fn apply_policy(&mut self, policy: &ExecutionPolicy) -> Result<(), LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        *super::lock_checked(&self.policy, "Execution")? = Some(policy.clone());
        *super::lock_checked(&self.last_kiosk_exit_time_ms, "Execution")? = None;
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.policy, "Execution")? = None;
        *super::lock_checked(&self.last_kiosk_exit_time_ms, "Execution")? = None;
        Ok(())
    }
}
