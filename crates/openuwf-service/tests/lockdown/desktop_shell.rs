//! Desktop Shell & User Input Containment Engine Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::DesktopPolicy;
use openuwf_service::lockdown::desktop::{
    Win32DesktopShellEngine, VK_ESCAPE, VK_F4, VK_LWIN, VK_RWIN, VK_SNAPSHOT, VK_SPACE, VK_TAB,
    WDA_MONITOR, WDA_NONE,
};
use openuwf_service::lockdown::traits::DesktopShellEngine;

#[test]
fn test_desktop_shell_default_state() {
    let engine = Win32DesktopShellEngine::new();
    let status = engine.query_status();
    assert!(!status.is_active);
    assert_eq!(status.clipboard_clear_count, 0);
    assert_eq!(engine.display_affinity_mode(), WDA_NONE);
}

#[test]
fn test_desktop_shell_hotkey_interception() {
    let mut engine = Win32DesktopShellEngine::new();
    let policy = DesktopPolicy {
        suppress_system_hotkeys: true,
        ..Default::default()
    };
    assert!(engine.apply_policy(&policy).is_ok());

    // 1. Windows Logo Keys
    assert!(engine.is_hotkey_intercepted(VK_LWIN, false, false, false));
    assert!(engine.is_hotkey_intercepted(VK_RWIN, false, false, false));
    assert!(engine.is_hotkey_intercepted(0x41, false, false, true)); // Win + A

    // 2. Alt + Tab (Task Switching)
    assert!(engine.is_hotkey_intercepted(VK_TAB, true, false, false));
    assert!(!engine.is_hotkey_intercepted(VK_TAB, false, false, false)); // Standard Tab key allowed

    // 3. Alt + F4 (Window Close)
    assert!(engine.is_hotkey_intercepted(VK_F4, true, false, false));
    assert!(!engine.is_hotkey_intercepted(VK_F4, false, false, false));

    // 4. Print Screen (Screen Capture)
    assert!(engine.is_hotkey_intercepted(VK_SNAPSHOT, false, false, false));

    // 5. Escape combinations
    assert!(engine.is_hotkey_intercepted(VK_ESCAPE, true, false, false)); // Alt + Esc
    assert!(engine.is_hotkey_intercepted(VK_ESCAPE, false, true, false)); // Ctrl + Esc (Start menu)
    assert!(!engine.is_hotkey_intercepted(VK_ESCAPE, false, false, false)); // Solo Esc permitted

    // 6. Alt + Space
    assert!(engine.is_hotkey_intercepted(VK_SPACE, true, false, false));
    assert!(!engine.is_hotkey_intercepted(VK_SPACE, false, false, false));
}

#[test]
fn test_desktop_shell_watermark_rendering() {
    let mut engine = Win32DesktopShellEngine::new();
    let mut policy = DesktopPolicy {
        // Disabled watermark
        enable_watermark: false,
        ..Default::default()
    };
    assert!(engine.apply_policy(&policy).is_ok());
    assert_eq!(
        engine.render_watermark_text("LAB-PC-01", "Student01", 1700000000),
        None
    );

    // Enabled watermark with template
    policy.enable_watermark = true;
    policy.watermark_text_template =
        String::from("CONFIDENTIAL: {HOSTNAME} - {USERNAME} ({TIMESTAMP})");
    assert!(engine.apply_policy(&policy).is_ok());

    let rendered = engine
        .render_watermark_text("LAB-PC-01", "Student01", 1700000000)
        .expect("Watermark should be rendered");

    assert_eq!(rendered, "CONFIDENTIAL: LAB-PC-01 - Student01 (1700000000)");
}

#[test]
fn test_desktop_shell_clipboard_focus_loss() {
    let mut engine = Win32DesktopShellEngine::new();
    let policy = DesktopPolicy {
        clear_clipboard_on_focus_loss: true,
        ..Default::default()
    };
    assert!(engine.apply_policy(&policy).is_ok());

    assert_eq!(engine.query_status().clipboard_clear_count, 0);

    // Trigger focus loss events
    assert!(engine.notify_focus_loss());
    assert!(engine.notify_focus_loss());
    assert_eq!(engine.query_status().clipboard_clear_count, 2);
}

#[test]
fn test_desktop_shell_display_affinity_modes() {
    let mut engine = Win32DesktopShellEngine::new();
    let mut policy = DesktopPolicy {
        enable_display_affinity: true,
        ..Default::default()
    };
    assert!(engine.apply_policy(&policy).is_ok());
    assert_eq!(engine.display_affinity_mode(), WDA_MONITOR);

    policy.enable_display_affinity = false;
    assert!(engine.apply_policy(&policy).is_ok());
    assert_eq!(engine.display_affinity_mode(), WDA_NONE);
}

#[test]
fn test_desktop_shell_apply_and_clear_lifecycle() {
    let mut engine = Win32DesktopShellEngine::new();
    let policy = DesktopPolicy::default();

    assert!(engine.apply_policy(&policy).is_ok());
    assert!(engine.query_status().is_active);

    assert!(engine.clear_policy().is_ok());
    assert!(!engine.query_status().is_active);
    assert!(!engine.is_hotkey_intercepted(VK_LWIN, false, false, false));
}

#[test]
fn test_desktop_shell_blocks_ctrl_shift_esc_for_task_manager() {
    let mut engine = Win32DesktopShellEngine::new();
    let mut policy = DesktopPolicy {
        suppress_system_hotkeys: false,
        disable_task_manager: true,
        ..Default::default()
    };
    engine.apply_policy(&policy).unwrap();

    // Ctrl+Shift+Esc must be intercepted whenever disable_task_manager is true even if general hotkeys aren't suppressed
    assert!(engine.is_hotkey_intercepted_full(VK_ESCAPE, false, true, true, false));
    // Solo Escape remains allowed
    assert!(!engine.is_hotkey_intercepted_full(VK_ESCAPE, false, false, false, false));

    // When both disable_task_manager and suppress_system_hotkeys are false, Ctrl+Shift+Esc passes
    policy.disable_task_manager = false;
    engine.apply_policy(&policy).unwrap();
    assert!(!engine.is_hotkey_intercepted_full(VK_ESCAPE, false, true, true, false));
}
