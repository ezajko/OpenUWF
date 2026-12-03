//! Desktop Shell & User Input Containment Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Enforces low-level keyboard hook policy (`WH_KEYBOARD_LL`), system policy registry
//! toggles (DisableTaskMgr, HideFastUserSwitching), display affinity anti-capture,
//! clipboard clearing, and dynamic on-screen watermark rendering.

use std::sync::Mutex;

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::DesktopPolicy;

use super::traits::DesktopShellEngine;

// Win32 Virtual Key Codes
pub const VK_TAB: u32 = 0x09;
pub const VK_SHIFT: u32 = 0x10;
pub const VK_ESCAPE: u32 = 0x1B;
pub const VK_SPACE: u32 = 0x20;
pub const VK_SNAPSHOT: u32 = 0x2C; // Print Screen
pub const VK_LWIN: u32 = 0x5B; // Left Windows Logo Key
pub const VK_RWIN: u32 = 0x5C; // Right Windows Logo Key
pub const VK_F4: u32 = 0x73; // F4 Function Key

// Windows Display Affinity Modes
pub const WDA_NONE: u32 = 0x00000000;
pub const WDA_MONITOR: u32 = 0x00000001; // Rendered black in captures
pub const WDA_EXCLUDEFROMCAPTURE: u32 = 0x00000011; // Excluded completely in Win10 2004+

/// Operational status of Desktop Shell & Input Containment.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DesktopShellStatus {
    pub is_active: bool,
    pub suppress_system_hotkeys: bool,
    pub disable_task_manager: bool,
    pub disable_lock_workstation: bool,
    pub disable_change_password: bool,
    pub hide_fast_user_switching: bool,
    pub clear_clipboard_on_focus_loss: bool,
    pub display_affinity_active: bool,
    pub watermark_active: bool,
    pub clipboard_clear_count: usize,
}

/// Concrete implementation of the Desktop Shell Engine.
pub struct Win32DesktopShellEngine {
    policy: Mutex<Option<DesktopPolicy>>,
    clipboard_clear_count: Mutex<usize>,
}

impl Default for Win32DesktopShellEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32DesktopShellEngine {
    pub fn new() -> Self {
        Self {
            policy: Mutex::new(None),
            clipboard_clear_count: Mutex::new(0),
        }
    }

    /// Queries live operational status.
    pub fn query_status(&self) -> DesktopShellStatus {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let clip_count = *super::lock_unpoisoned(&self.clipboard_clear_count);

        match &*policy_guard {
            Some(p) => DesktopShellStatus {
                is_active: true,
                suppress_system_hotkeys: p.suppress_system_hotkeys,
                disable_task_manager: p.disable_task_manager,
                disable_lock_workstation: p.disable_lock_workstation,
                disable_change_password: p.disable_change_password,
                hide_fast_user_switching: p.hide_fast_user_switching,
                clear_clipboard_on_focus_loss: p.clear_clipboard_on_focus_loss,
                display_affinity_active: p.enable_display_affinity,
                watermark_active: p.enable_watermark,
                clipboard_clear_count: clip_count,
            },
            None => DesktopShellStatus::default(),
        }
    }

    /// Evaluates whether a low-level keystroke should be intercepted and swallowed.
    pub fn is_hotkey_intercepted(
        &self,
        vk_code: u32,
        is_alt_down: bool,
        is_ctrl_down: bool,
        is_win_down: bool,
    ) -> bool {
        self.is_hotkey_intercepted_full(vk_code, is_alt_down, is_ctrl_down, false, is_win_down)
    }

    /// Evaluates low-level keystroke interception including Shift modifier (`Ctrl+Shift+Esc`).
    pub fn is_hotkey_intercepted_full(
        &self,
        vk_code: u32,
        is_alt_down: bool,
        is_ctrl_down: bool,
        is_shift_down: bool,
        is_win_down: bool,
    ) -> bool {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let policy = match &*policy_guard {
            Some(p) => p,
            None => return false,
        };

        // Ctrl + Shift + Esc (Direct Task Manager launch) blocked whenever hotkeys OR task manager are restricted
        if vk_code == VK_ESCAPE
            && is_ctrl_down
            && is_shift_down
            && (policy.suppress_system_hotkeys || policy.disable_task_manager)
        {
            return true;
        }

        if !policy.suppress_system_hotkeys {
            return false;
        }

        // 1. Windows Key (Solo or combination)
        if vk_code == VK_LWIN || vk_code == VK_RWIN || is_win_down {
            return true;
        }

        // 2. Alt + Tab (Task Switching)
        if vk_code == VK_TAB && is_alt_down {
            return true;
        }

        // 3. Alt + F4 (Window Close)
        if vk_code == VK_F4 && is_alt_down {
            return true;
        }

        // 4. Alt + Escape or Ctrl + Escape (Start Menu / App Cycling)
        if vk_code == VK_ESCAPE && (is_alt_down || is_ctrl_down) {
            return true;
        }

        // 5. Print Screen (VK_SNAPSHOT - Screen Capture)
        if vk_code == VK_SNAPSHOT {
            return true;
        }

        // 6. Alt + Space (Window System Menu)
        if vk_code == VK_SPACE && is_alt_down {
            return true;
        }

        false
    }

    /// Dynamically expands the configured watermark template string.
    pub fn render_watermark_text(
        &self,
        hostname: &str,
        username: &str,
        timestamp: u64,
    ) -> Option<String> {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let policy = policy_guard.as_ref()?;

        if !policy.enable_watermark {
            return None;
        }

        let rendered = policy
            .watermark_text_template
            .replace("{HOSTNAME}", hostname)
            .replace("{USERNAME}", username)
            .replace("{TIMESTAMP}", &timestamp.to_string());

        Some(rendered)
    }

    /// Notifies the engine of an application focus loss event.
    /// Returns true if the clipboard was cleared.
    pub fn notify_focus_loss(&self) -> bool {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        let policy = match &*policy_guard {
            Some(p) => p,
            None => return false,
        };

        if policy.clear_clipboard_on_focus_loss {
            let mut count = super::lock_unpoisoned(&self.clipboard_clear_count);
            *count += 1;
            true
        } else {
            false
        }
    }

    /// Returns the target Windows Display Affinity mode code.
    pub fn display_affinity_mode(&self) -> u32 {
        let policy_guard = super::lock_unpoisoned(&self.policy);
        match &*policy_guard {
            Some(p) if p.enable_display_affinity => WDA_MONITOR,
            _ => WDA_NONE,
        }
    }

    /// Clears the Win32 desktop clipboard (`OpenClipboard` + `EmptyClipboard` + `CloseClipboard`).
    pub fn enforce_live_clipboard_clear(&self) -> Result<(), openuwf_protocol::OuwfError> {
        openuwf_win32::clear_win32_clipboard()?;
        let mut count = super::lock_unpoisoned(&self.clipboard_clear_count);
        *count += 1;
        Ok(())
    }

    /// Applies `SetWindowDisplayAffinity` to a native window handle (`HWND`).
    pub fn apply_window_display_affinity(
        &self,
        hwnd_raw: usize,
        affinity: u32,
    ) -> Result<(), openuwf_protocol::OuwfError> {
        openuwf_win32::set_window_display_affinity(hwnd_raw, affinity)
    }
}

impl DesktopShellEngine for Win32DesktopShellEngine {
    fn apply_policy(&mut self, policy: &DesktopPolicy) -> Result<(), LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        *super::lock_checked(&self.policy, "Desktop")? = Some(policy.clone());
        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        *super::lock_checked(&self.policy, "Desktop")? = None;
        Ok(())
    }
}
