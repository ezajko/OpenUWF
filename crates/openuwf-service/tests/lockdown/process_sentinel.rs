//! Process Sentinel & Execution Containment Engine Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::{ExecutionContainmentMode, ExecutionPolicy, MonitoredBinary};
use openuwf_service::lockdown::process::ProcessSentinel;
use openuwf_service::lockdown::traits::ProcessSentinelEngine;

#[test]
fn test_process_sentinel_default_state() {
    let sentinel = ProcessSentinel::new();
    let status = sentinel.query_status();
    assert!(!status.is_active);
    assert_eq!(status.mode, ExecutionContainmentMode::Disabled);
    assert!(sentinel.violations().is_empty());
    assert!(sentinel.terminated_records().is_empty());
}

#[test]
fn test_process_sentinel_critical_os_binaries_never_blocked() {
    let mut sentinel = ProcessSentinel::new();
    let policy = ExecutionPolicy {
        mode: ExecutionContainmentMode::AllowlistOnly,
        binaries: vec![MonitoredBinary {
            executable_name: String::from("CustomApp.exe"),
            path_pattern: None,
            expected_sha256: None,
            description: String::from("Only this allowed"),
        }],
        block_virtualization: true,
        ..Default::default()
    };
    assert!(sentinel.apply_policy(&policy).is_ok());

    // Essential OS binaries must be unconditionally permitted
    assert!(sentinel.evaluate_process("csrss.exe", None, None));
    assert!(sentinel.evaluate_process("smss.exe", None, None));
    assert!(sentinel.evaluate_process("winlogon.exe", None, None));
    assert!(sentinel.evaluate_process("OpenUWFService.exe", None, None));
    assert!(sentinel.evaluate_process("ouwfctl.exe", None, None));
    assert!(sentinel.evaluate_process("OpenUWF-UI.exe", None, None));

    assert!(sentinel.violations().is_empty());
}

#[test]
fn test_process_sentinel_virtualization_containment() {
    let mut sentinel = ProcessSentinel::new();
    let policy = ExecutionPolicy {
        mode: ExecutionContainmentMode::Disabled, // Even if general allowlist is disabled
        block_virtualization: true,
        ..Default::default()
    };
    assert!(sentinel.apply_policy(&policy).is_ok());

    // Virtualization / Sandbox processes
    assert!(!sentinel.evaluate_process("wsl.exe", None, None));
    assert!(!sentinel.evaluate_process("vmwp.exe", None, None));
    assert!(!sentinel.evaluate_process("VirtualBoxVM.exe", None, None));
    assert!(!sentinel.evaluate_process("WindowsSandboxClient.exe", None, None));

    assert_eq!(sentinel.violations().len(), 4);
    assert_eq!(
        sentinel.violations()[0].action_taken,
        "TERMINATE_VIRTUALIZATION"
    );
    assert_eq!(sentinel.terminated_records().len(), 4);
}

#[test]
fn test_process_sentinel_allowlist_mode() {
    let mut sentinel = ProcessSentinel::new();
    let policy = ExecutionPolicy {
        mode: ExecutionContainmentMode::AllowlistOnly,
        binaries: vec![
            MonitoredBinary {
                executable_name: String::from("msedge.exe"),
                path_pattern: Some(String::from(r"C:\Program Files (x86)\Microsoft\Edge\*")),
                expected_sha256: None,
                description: String::from("Authorized Browser"),
            },
            MonitoredBinary {
                executable_name: String::from("SafeExamBrowser.exe"),
                path_pattern: None,
                expected_sha256: None,
                description: String::from("SEB Exam Shell"),
            },
        ],
        block_virtualization: true,
        ..Default::default()
    };
    assert!(sentinel.apply_policy(&policy).is_ok());

    // 1. Authorized binary in correct path
    assert!(sentinel.evaluate_process(
        "msedge.exe",
        Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        None
    ));
    assert!(sentinel.violations().is_empty());

    // 2. Authorized binary in illegitimate path (e.g. Temp directory spoofing)
    assert!(!sentinel.evaluate_process(
        "msedge.exe",
        Some(r"C:\Users\Student\AppData\Local\Temp\msedge.exe"),
        None
    ));
    assert_eq!(sentinel.violations().len(), 1);
    assert_eq!(
        sentinel.violations()[0].action_taken,
        "TERMINATE_UNLISTED_PROCESS"
    );

    // 3. Prohibited binary
    assert!(!sentinel.evaluate_process("discord.exe", None, None));
    assert_eq!(sentinel.violations().len(), 2);
}

#[test]
fn test_process_sentinel_denylist_mode() {
    let mut sentinel = ProcessSentinel::new();
    let policy = ExecutionPolicy {
        mode: ExecutionContainmentMode::Denylist,
        binaries: vec![
            MonitoredBinary {
                executable_name: String::from("cheatengine.exe"),
                path_pattern: None,
                expected_sha256: None,
                description: String::from("Memory Scanner"),
            },
            MonitoredBinary {
                executable_name: String::from("telegram.exe"),
                path_pattern: None,
                expected_sha256: None,
                description: String::from("Messenger"),
            },
        ],
        ..Default::default()
    };
    assert!(sentinel.apply_policy(&policy).is_ok());

    // Denylisted processes
    assert!(!sentinel.evaluate_process("cheatengine.exe", None, None));
    assert!(!sentinel.evaluate_process("telegram.exe", None, None));
    assert_eq!(sentinel.violations().len(), 2);
    assert_eq!(
        sentinel.violations()[0].action_taken,
        "TERMINATE_DENYLISTED_PROCESS"
    );

    // Unlisted standard process
    assert!(sentinel.evaluate_process("notepad.exe", None, None));
    assert_eq!(sentinel.violations().len(), 2);
}

#[test]
fn test_process_sentinel_kiosk_auto_respawn_timing() {
    let mut sentinel = ProcessSentinel::new();
    let policy = ExecutionPolicy {
        mode: ExecutionContainmentMode::AllowlistOnly,
        binaries: vec![MonitoredBinary {
            executable_name: String::from("kiosk_app.exe"),
            path_pattern: None,
            expected_sha256: None,
            description: String::from("Kiosk"),
        }],
        kiosk_primary_binary: Some(String::from("kiosk_app.exe")),
        auto_respawn_kiosk: true,
        respawn_delay_ms: 500,
        ..Default::default()
    };
    assert!(sentinel.apply_policy(&policy).is_ok());

    // 1. Process is running -> No respawn needed
    let running = ["explorer.exe", "kiosk_app.exe"];
    assert_eq!(sentinel.check_kiosk_respawn(&running, 1000), None);

    // 2. Process exits -> First detection records exit time, returns None
    let stopped = ["explorer.exe"];
    assert_eq!(sentinel.check_kiosk_respawn(&stopped, 2000), None);

    // 3. Before delay has passed (e.g. 2300ms vs 2000ms, delay is 500ms) -> Still None
    assert_eq!(sentinel.check_kiosk_respawn(&stopped, 2300), None);

    // 4. Past delay (2500ms vs 2000ms) -> Signals respawn!
    let respawn_cmd = sentinel.check_kiosk_respawn(&stopped, 2501);
    assert_eq!(respawn_cmd, Some(String::from("kiosk_app.exe")));
}

#[test]
fn test_process_sentinel_none_bypass_blocked() {
    let mut sentinel = ProcessSentinel::new();
    let mut exec = ExecutionPolicy {
        mode: ExecutionContainmentMode::AllowlistOnly,
        ..Default::default()
    };
    exec.binaries.push(MonitoredBinary {
        executable_name: String::from("exam.exe"),
        path_pattern: Some(String::from(r"C:\Program Files\Exam\*")),
        expected_sha256: Some(String::from("deadbeef")),
        description: String::from("Exam Client"),
    });
    sentinel.apply_policy(&exec).unwrap();

    assert!(!sentinel.evaluate_process("exam.exe", None, None));
    assert!(!sentinel.evaluate_process("exam.exe", Some(r"C:\Program Files\Exam\exam.exe"), None));
    assert!(sentinel.evaluate_process(
        "exam.exe",
        Some(r"C:\Program Files\Exam\exam.exe"),
        Some("DEADBEEF")
    ));
}
