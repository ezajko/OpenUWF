//! Native Win32 Window Management & Hotkey Hook
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::sync::Arc;

use crate::state::UiController;

pub struct ApplicationWindow {
    pub controller: Arc<UiController>,
}

impl ApplicationWindow {
    pub fn new(controller: Arc<UiController>) -> Self {
        Self { controller }
    }

    pub fn run(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            use winsafe::{gui, co, prelude::*};

            let wnd = gui::WindowMain::new(
                gui::WindowMainOpts {
                    title: "OpenUWF Administrative Console",
                    size: (650, 480),
                    ..Default::default()
                },
            );

            let ctrl = self.controller.clone();
            let wnd_clone = wnd.clone();

            wnd.on().wm_create(move |_| {
                let hwnd = wnd_clone.hwnd();
                let mod_flags = co::MOD::from_raw(ctrl.config.hotkey_modifiers as u16);
                let vk = co::VK::from_raw(ctrl.config.hotkey_vkey as u16);

                let _ = hwnd.RegisterHotKey(1001, mod_flags, vk);
                Ok(0)
            });

            wnd.on().wm_hotkey(move |p| {
                if p.hotkey_id == 1001 {
                    // Hotkey triggered: summon administrative window
                }
                Ok(())
            });

            let wnd_close = wnd.clone();
            wnd.on().wm_destroy(move || {
                let hwnd = wnd_close.hwnd();
                let _ = hwnd.UnregisterHotKey(1001);
                winsafe::post_quit_message(0);
            });

            wnd.run_main(None).map_err(|e| format!("{e}"))?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}
