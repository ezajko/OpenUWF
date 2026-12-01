# OpenUWF Technical Specification: 04 — Native Win32 Administration UI (`OpenUWF-UI`)

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/openuwf-ui`  
**Target:** Native Win32 Administration Console & Stealth Hotkey Service for Windows 10/11 (Session 1+)  

---

## 1. Overview & Objectives

`OpenUWF-UI.exe` is the native administration console of the OpenUWF workstation immutability suite. Running in the interactive user desktop session (Session 1+), it operates primarily as a stealth background daemon awaiting a global administrative shortcut (`Ctrl + Alt + Shift + U`) or direct invocation.

### Key Architectural Pillars
1. **Zero External Rendering Dependencies & Sub-1MB Footprint:** Engineered purely in Rust using **`winsafe`** (binding to native Win32 `user32.dll`, `gdi32.dll`, and `comctl32.dll` v6). Completely avoids DirectX, OpenGL, or software WARP GPU rendering frameworks (e.g. `egui`/`wgpu`), ensuring 0% idle CPU and seamless execution over Remote Desktop (RDP), Hyper-V Basic Sessions (VGA), and minimal kiosk systems.
2. **Zero Hardcoding & Configurability:** Hotkey combinations, pipe paths, refresh timeouts, and stealth options are declared in typed, validated configuration structures (`UiConfig`).
3. **Stealth Hotkey Activation:** Registers a global hotkey (`RegisterHotKey`) to intercept administrative summon requests, presenting a password authentication modal before revealing sensitive workstation controls.
4. **Testable State Engine (TDD):** UI state logic, telemetry tracking, authentication flows, and command dispatching are isolated within a testable `UiState` controller decoupled from concrete Win32 window handles via an `IpcTransport` abstraction.

---

## 2. Window Lifecycle & Stealth Architecture

```
                                Application Startup
                                         │
                                         ▼
                            ┌────────────────────────┐
                            │  Parse UiConfig        │
                            └────────────┬───────────┘
                                         │
                                         ▼
                            ┌────────────────────────┐
                            │  CreateWindowMain      │
                            │  (Hidden: SW_HIDE)     │
                            └────────────┬───────────┘
                                         │
                                         ▼
                            ┌────────────────────────┐
                            │ RegisterHotKey         │
                            │ (Ctrl+Alt+Shift+U)     │
                            └────────────┬───────────┘
                                         │
                                         ▼
                            ┌────────────────────────┐
                            │ Win32 Message Pump     │◄─────────────────┐
                            │ (0% CPU Idle)          │                  │
                            └────────────┬───────────┘                  │
                                         │                              │
                          WM_HOTKEY Received                            │
                                         │                              │
                                         ▼                              │
                            ┌────────────────────────┐                  │
                            │  Authenticated?        │                  │
                            └────┬──────────────┬────┘                  │
                                 │              │                       │
                                No             Yes                      │
                                 │              │                       │
                                 ▼              ▼                       │
                   ┌──────────────────┐  ┌──────────────────┐           │
                   │ Show Auth Modal  │  │ Show Dashboard   │           │
                   │ (Verify Passwd)  │  │ (ShowWindow)     │           │
                   └─────────┬────────┘  └─────────┬────────┘           │
                             │                     │                    │
                             └──────────┬──────────┘                    │
                                        │ User Closes Window (WM_CLOSE) │
                                        └───────────────────────────────┘
                                          (Hide Window, Do NOT Exit)
```

1. **Initialization:** Initializes `winsafe::gui::WindowMain` in hidden state (`SW_HIDE`). Registers global hotkey on `WM_CREATE`.
2. **Stealth Residence:** Does not display an icon in the Windows Taskbar or Task Switcher (`Alt + Tab`) while in stealth mode.
3. **Activation (`WM_HOTKEY`):**
   - If not authenticated (or token expired): Pops `AuthModal` dialog.
   - Upon successful challenge-response handshake: Reveals main tabbed administration console.
4. **Deactivation (`WM_CLOSE`):** Intercepts close requests, hiding the window rather than terminating the process, remaining resident in memory.
5. **Termination:** Intercepts administrative exit or SCM shutdown, cleanly invoking `UnregisterHotKey` before calling `PostQuitMessage(0)`.

---

## 3. UI Configuration Model (`UiConfig`)

In accordance with our **Zero Hardcoding Mandate**, all window and hotkey parameters are fully configurable:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UiConfig {
    pub pipe_name: String,
    pub timeout_secs: u64,
    pub hotkey_modifiers: u32,  // Bitmask: MOD_CONTROL (2) | MOD_ALT (1) | MOD_SHIFT (4) = 7
    pub hotkey_vkey: u32,       // VK_U = 0x55
    pub stealth_mode: bool,     // If true, starts hidden and hides on close
    pub show_tray_icon: bool,   // If true, places an icon in the system notification area
    pub telemetry_refresh_ms: u64,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            pipe_name: String::from(r"\\.\pipe\OpenUWF_IPC"),
            timeout_secs: 15,
            hotkey_modifiers: 0x0007, // Ctrl + Alt + Shift
            hotkey_vkey: 0x55,       // 'U'
            stealth_mode: true,
            show_tray_icon: false,
            telemetry_refresh_ms: 2000,
        }
    }
}
```

---

## 4. UI State Controller (`UiState`)

The presentation layer separates Win32 control rendering from application state. `UiState` manages the active view, authentication tokens, and cached telemetry:

```rust
use openuwf_protocol::{FilterStatusDto, OverlayTelemetryDto, VolumeStatusDto};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard = 0,
    ExclusionsAndCommit = 1,
    Maintenance = 2,
    WorkstationLockdown = 3,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UiState {
    pub authenticated: bool,
    pub session_token: Option<[u8; 32]>,
    pub active_tab: ActiveTab,
    pub status: Option<FilterStatusDto>,
    pub telemetry: Option<OverlayTelemetryDto>,
    pub error_message: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            authenticated: false,
            session_token: None,
            active_tab: ActiveTab::Dashboard,
            status: None,
            telemetry: None,
            error_message: None,
        }
    }
}

impl UiState {
    pub fn is_unlocked(&self) -> bool {
        self.authenticated && self.session_token.is_some()
    }

    pub fn lock(&mut self) {
        self.authenticated = false;
        self.session_token = None;
    }

    pub fn unlock(&mut self, token: [u8; 32]) {
        self.authenticated = true;
        self.session_token = Some(token);
        self.error_message = None;
    }

    pub fn switch_tab(&mut self, tab: ActiveTab) {
        self.active_tab = tab;
    }
}
```

---

## 5. Screen & Control Layout Specification

### 5.1 Screen 1: Authentication Modal Dialog
- **Dialog Controls:**
  - `Static`: *"Authentication Required — Enter Administrator Passphrase"*
  - `Edit` (`ES_PASSWORD`): Masked passphrase input
  - `Button` (`IDOK`): *"Unlock"*
  - `Button` (`IDCANCEL`): *"Cancel"*
- **Event Handling:**
  - `IDOK` executes salted PBKDF2-HMAC-SHA256 challenge-response authentication (`IpcRequest::RequestAuthChallenge` -> `IpcResponse::AuthChallenge` -> `IpcRequest::AuthResponse`) over the IPC transport.
  - On `IpcResponse::Authenticated`: stores token in `UiState`, closes modal, and displays main console.
  - On `IpcResponse::Error`: highlights edit box in red, displays error toast/label.

### 5.2 Screen 2: Main Dashboard Tab
- **Tab 1 Controls (`Dashboard`):**
  - **Status Box:** Bold label displaying current state (`FROZEN` / `THAWED`).
  - **Radio Group (Next Boot Configuration):**
    - `(o) Keep System Frozen`
    - `( ) Thaw Permanently`
    - `( ) Thaw for [ N ] Boot Cycles` (Numeric Edit control)
  - **Overlay Telemetry Group:**
    - `ProgressBar`: Tier 1 RAM Cache usage percentage.
    - `ProgressBar`: Tier 2 Disk Swap usage percentage.
  - **Volume List (`ListView`):**
    - Columns: `Volume`, `Mount Point`, `Status`, `Exclusions`.
  - **Action Buttons:**
    - `[ Apply Changes for Next Boot ]`
    - `[ Reboot Workstation Now ]`

### 5.3 Screen 3: Exclusions & Live Commit Tab
- **Tab 2 Controls (`ExclusionsAndCommit`):**
  - **Exclusion List (`ListView`):** Lists persistent path exclusions.
  - **Buttons:** `[ Add Exclusion... ]`, `[ Remove Selected ]`.
  - **Live Commit Group:**
    - `Edit`: Target file path.
    - `Button`: `[ Browse... ]` (Win32 `GetOpenFileNameW`).
    - `Button`: `[ Commit File to Disk Now ]`.

### 5.4 Screen 4: Software Maintenance Tab
- **Tab 3 Controls (`Maintenance`):**
  - **Profile Selection (`ComboBox`):** Configured maintenance task profiles.
  - **Schedule Controls:** Checkbox to enable automated scheduled runs.
  - **Action Button:** `[ Trigger Maintenance Run Now ]`.

### 5.5 Screen 5: Workstation Lockdown Tab
- **Tab 4 Controls (`WorkstationLockdown`):**
  - **Options:**
    - `LockdownProfile` selector, Pre-Flight check view, and break-glass recovery controls.
    - `[X] Block USB Mass Storage`
    - `[X] Enable WFP Network Isolation` (Allowed LMS URL / Whitelist input)
  - **Action Button:** `[ Activate Workstation Lockdown ]`.

---

## 6. Verification & Test Plan

1. **UI State Logic Unit Tests:**
   - Test authentication locking/unlocking lifecycle and token expiration.
   - Test tab switching state transitions.
   - Test error message caching and clearing.
2. **Config Validation Tests:**
   - Test default `UiConfig` parameter validity.
   - Test hotkey bitmask validation.
3. **IPC Dispatching Tests:**
   - Test UI state controller dispatching `Authenticate`, `GetStatus`, `ThawForReboots`, and `CommitFile` requests to a `MockIpcTransport`.

---

## 7. Architectural Revisions & Current Scope (2026-12-01 Audit — ADR-014 / A-11 / A-13)

1. **Implemented Host/Controller State (`state.rs`, `config.rs`, `window.rs`):**
   - `UiConfig::validate()` enforces valid `\\.\pipe\<name>` paths, non-zero `timeout_secs`, valid Win32 `hotkey_modifiers` bitmasks (`0x0001..=0x000F`), `hotkey_vkey` (`1..=0xFE`), and `telemetry_refresh_ms >= 500`.
   - `UiState` tracks `authenticated`, `session_token`, `active_tab: ActiveTab` (`WorkstationLockdown = 3`), cached `status`/`telemetry`, and `error_message` (via `set_error`/`clear_error`), while `UiState::lock()` clears `authenticated`, `session_token`, cached `status`/`telemetry`, `error_message`, and resets `active_tab` to `ActiveTab::Dashboard`.
   - `UiController` implements `new`, `login` (PBKDF2-HMAC-SHA256 challenge-response), `refresh_status`, `refresh_telemetry`, `set_protection`, `thaw_for_reboots`, and `commit_file` (automatically wrapping privileged requests in `IpcRequest::WithSession` when a session token is present).
   - `crates/openuwf-ui` enforces `#![forbid(unsafe_code)]`; `ApplicationWindow::run_with_visibility` validates `UiConfig` on startup, wires `winsafe` 0.0.29 (`WindowMain`, safe `co::MOD`/`co::VK` helpers without `from_raw`, `wm(co::WM::HOTKEY, ...)` summoning/focusing the window, `wm_destroy` cleanup calling `UnregisterHotKey` + `winsafe::PostQuitMessage(0)`), and honors `stealth_mode` / `--show`.
2. **Deferred Native Windows Controls, Dual-Pipe & Session 1 Companion (`[Deferred: Batch 5 / R-03]`):**
   - Dual-pipe telemetry (`ServiceConfig.telemetry_pipe_name` alongside `UiConfig.pipe_name`) and concrete Windows `NamedPipeTransport` (`openuwf-win32` dependency).
   - Client-side `expires_at_utc` tracking in `UiState`, `AuthModal` gating inside `WM_HOTKEY`, `WM_CLOSE` hide-to-tray behavior, `WM_TIMER` polling driven by `telemetry_refresh_ms`, tray icon (`Shell_NotifyIconW`), and native Win32 child controls for the 5 tabs/dialogs (`AuthModal`, `Dashboard`, `ExclusionsAndCommit`, `Maintenance`, `WorkstationLockdown`) plus exclusion/maintenance/reboot/lockdown `UiController` helper methods.
   - Session 1 lockdown companion hooks (`WH_KEYBOARD_LL` hotkey thread, `EmptyClipboard()` on focus loss, `SetWindowDisplayAffinity(WDA_MONITOR)`, and transparent watermark overlay).
