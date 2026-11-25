# `openuwf-ui`

Native Win32 administration console and Session 1 tray daemon (`openuwf-ui.exe`).

## Problem

Kiosk operators and local technicians need a lightweight tray indicator and administrative console to inspect write-filter state, view overlay usage, and perform authenticated lock/thaw/commit actions without spawning a browser or heavyweight runtime.

## Solution

- **`config.rs` (`UiConfig`)**: Typed configuration for pipe name, IPC timeout, global summon hotkey (`hotkey_modifiers`, `hotkey_vkey`), stealth mode, and telemetry refresh interval (`>= 500 ms`).
- **`state.rs` (`UiState`, `UiController`)**: Manages authentication state, active UI tab, cached filter status, and overlay telemetry. `UiState::lock()` clears cached status, telemetry, and error messages and resets the active tab; failed re-login attempts automatically lock the session.
- **`window.rs`**: Win32 window and message loop integration via `winsafe` on Windows targets.

## Constraints

- `#![forbid(unsafe_code)]`.

## References

- [Spec 04: Win32 UI (`winsafe`)](../../docs/specs/04-win32-ui-winsafe.md)
- [User Guide](../../docs/user-guide.md)
