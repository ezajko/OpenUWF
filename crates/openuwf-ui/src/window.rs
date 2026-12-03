//! Native Win32 Window Management & Hotkey Hook
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use crate::state::UiController;

#[cfg(windows)]
const HOTKEY_SUMMON_ID: i32 = 1001;

pub struct ApplicationWindow {
    pub controller: Arc<UiController>,
}

impl ApplicationWindow {
    pub fn new(controller: Arc<UiController>) -> Self {
        Self { controller }
    }

    pub fn run(&self) -> Result<(), String> {
        self.run_with_visibility(false)
    }

    pub fn run_with_visibility(&self, show_immediately: bool) -> Result<(), String> {
        self.controller
            .config
            .validate()
            .map_err(|e| format!("{e}"))?;

        #[cfg(windows)]
        {
            use winsafe::{co, gui, msg, prelude::*};

            let start_hidden = self.controller.config.stealth_mode && !show_immediately;
            let default_opts = gui::WindowMainOpts::default();
            let style = if start_hidden {
                default_opts.style & !co::WS::VISIBLE
            } else {
                default_opts.style
            };

            let wnd = gui::WindowMain::new(gui::WindowMainOpts {
                title: "OpenUWF Administrative Console",
                size: (650, 480),
                style,
                ..default_opts
            });

            let ctrl = self.controller.clone();
            let wnd_clone = wnd.clone();

            wnd.on().wm_create(move |_| {
                let hwnd = wnd_clone.hwnd();
                let mod_flags = hotkey_modifiers_from_mask(ctrl.config.hotkey_modifiers);
                let vk = hotkey_vk_from_code(ctrl.config.hotkey_vkey).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Unsupported hotkey virtual-key code",
                    )
                })?;

                let _ = hwnd.RegisterHotKey(HOTKEY_SUMMON_ID, mod_flags, vk);
                let _ = openuwf_win32::set_window_display_affinity(
                    hwnd.ptr() as usize,
                    openuwf_win32::DEFAULT_DISPLAY_AFFINITY_EXCLUDE_CAPTURE,
                );
                Ok(0)
            });

            let wnd_hotkey = wnd.clone();
            wnd.on().wm(co::WM::HOTKEY, move |p: msg::Wm| {
                if p.wparam == HOTKEY_SUMMON_ID as usize {
                    let hwnd = wnd_hotkey.hwnd();
                    hwnd.ShowWindow(co::SW::SHOW);
                    let _ = hwnd.SetForegroundWindow();
                }
                Ok(0)
            });

            let wnd_close = wnd.clone();
            wnd.on().wm_destroy(move || {
                let hwnd = wnd_close.hwnd();
                let _ = hwnd.UnregisterHotKey(HOTKEY_SUMMON_ID);
                winsafe::PostQuitMessage(0);
                Ok(())
            });

            let cmd_show = if start_hidden {
                Some(co::SW::HIDE)
            } else {
                Some(co::SW::SHOW)
            };
            wnd.run_main(cmd_show).map_err(|e| format!("{e}"))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = show_immediately;
            Ok(())
        }
    }
}

#[cfg(windows)]
fn hotkey_modifiers_from_mask(mask: u32) -> winsafe::co::MOD {
    use winsafe::co::MOD;

    let mut flags = MOD::default();
    if (mask & 0x0001) != 0 {
        flags |= MOD::ALT;
    }
    if (mask & 0x0002) != 0 {
        flags |= MOD::CONTROL;
    }
    if (mask & 0x0004) != 0 {
        flags |= MOD::SHIFT;
    }
    if (mask & 0x0008) != 0 {
        flags |= MOD::WIN;
    }
    flags
}

#[cfg(windows)]
fn hotkey_vk_from_code(vkey: u32) -> Option<winsafe::co::VK> {
    use winsafe::co::VK;

    match vkey {
        0x09 => Some(VK::TAB),
        0x0D => Some(VK::RETURN),
        0x1B => Some(VK::ESCAPE),
        0x20 => Some(VK::SPACE),
        0x21 => Some(VK::PRIOR),
        0x22 => Some(VK::NEXT),
        0x23 => Some(VK::END),
        0x24 => Some(VK::HOME),
        0x2D => Some(VK::INSERT),
        0x2E => Some(VK::DELETE),
        0x30 => Some(VK::CHAR_0),
        0x31 => Some(VK::CHAR_1),
        0x32 => Some(VK::CHAR_2),
        0x33 => Some(VK::CHAR_3),
        0x34 => Some(VK::CHAR_4),
        0x35 => Some(VK::CHAR_5),
        0x36 => Some(VK::CHAR_6),
        0x37 => Some(VK::CHAR_7),
        0x38 => Some(VK::CHAR_8),
        0x39 => Some(VK::CHAR_9),
        0x41 => Some(VK::CHAR_A),
        0x42 => Some(VK::CHAR_B),
        0x43 => Some(VK::CHAR_C),
        0x44 => Some(VK::CHAR_D),
        0x45 => Some(VK::CHAR_E),
        0x46 => Some(VK::CHAR_F),
        0x47 => Some(VK::CHAR_G),
        0x48 => Some(VK::CHAR_H),
        0x49 => Some(VK::CHAR_I),
        0x4A => Some(VK::CHAR_J),
        0x4B => Some(VK::CHAR_K),
        0x4C => Some(VK::CHAR_L),
        0x4D => Some(VK::CHAR_M),
        0x4E => Some(VK::CHAR_N),
        0x4F => Some(VK::CHAR_O),
        0x50 => Some(VK::CHAR_P),
        0x51 => Some(VK::CHAR_Q),
        0x52 => Some(VK::CHAR_R),
        0x53 => Some(VK::CHAR_S),
        0x54 => Some(VK::CHAR_T),
        0x55 => Some(VK::CHAR_U),
        0x56 => Some(VK::CHAR_V),
        0x57 => Some(VK::CHAR_W),
        0x58 => Some(VK::CHAR_X),
        0x59 => Some(VK::CHAR_Y),
        0x5A => Some(VK::CHAR_Z),
        0x70 => Some(VK::F1),
        0x71 => Some(VK::F2),
        0x72 => Some(VK::F3),
        0x73 => Some(VK::F4),
        0x74 => Some(VK::F5),
        0x75 => Some(VK::F6),
        0x76 => Some(VK::F7),
        0x77 => Some(VK::F8),
        0x78 => Some(VK::F9),
        0x79 => Some(VK::F10),
        0x7A => Some(VK::F11),
        0x7B => Some(VK::F12),
        0x7C => Some(VK::F13),
        0x7D => Some(VK::F14),
        0x7E => Some(VK::F15),
        0x7F => Some(VK::F16),
        0x80 => Some(VK::F17),
        0x81 => Some(VK::F18),
        0x82 => Some(VK::F19),
        0x83 => Some(VK::F20),
        0x84 => Some(VK::F21),
        0x85 => Some(VK::F22),
        0x86 => Some(VK::F23),
        0x87 => Some(VK::F24),
        _ => None,
    }
}
