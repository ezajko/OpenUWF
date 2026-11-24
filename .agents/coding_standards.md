# OpenUWF Coding Standards & Safety Guidelines

**Author:** Ernedin Zajko <ezajko@root.ba>  

---

## 1. Fundamental Engineering Tenets

1. **Idiomatic Rust First:**
   - Adhere to the Rust API Guidelines (`C-GOOD`, `C-CONV`).
   - Use newtypes to prevent primitive obsession (e.g. `VolumeIndex(u32)`, `LbaOffset(u64)`).
   - Leverage RAII (Resource Acquisition Is Initialization) for handles, allocations, and locks.
2. **Safe Rust Default:**
   - User-mode crates (`openuwf-protocol`, `openuwf-service`, `ouwfctl`, `openuwf-ui`) must strive for safe Rust.
   - Any `unsafe` block in user-mode or kernel-mode must be accompanied by a detailed `// SAFETY:` block documenting:
     - Exact preconditions required by the caller.
     - Pointer validity and memory alignment guarantees.
     - Concurrency and lock guarantees.
3. **Configuration Over Hardcoding:**
   - **Never hardcode values.** All timeouts, buffer sizes, paths, pipe names, thresholds, and limits must be configurable via configuration structs, config files (e.g. TOML/JSON), environment variables, or CLI arguments.
   - Provide explicit, validated defaults through the `Default` trait.
4. **Specification-Driven TDD:**
   - Write specifications before implementation.
   - If an implementation fails or exposes ambiguity, fix the specification first.
   - Unit tests must validate both the happy path and malicious/corrupted inputs.

---

## 2. Kernel Mode (`openuwf-driver`) Rules

1. **`#![no_std]` Mandate:**
   - The driver must strictly be `#[no_std]`.
   - Dynamic allocations must only use kernel allocators (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`).
2. **Panic Handling:**
   - Set `panic = "abort"` in Cargo profiles. A kernel panic produces an immediate bugcheck; all failure conditions must be returned as NTSTATUS codes.
3. **IRQL Discipline:**
   - Document the expected IRQL (`PASSIVE_LEVEL`, `APC_LEVEL`, `DISPATCH_LEVEL`) for every internal driver function.
   - Never touch paged memory or issue synchronous disk I/O at `DISPATCH_LEVEL`.
4. **Fail-Safe Capacity Limit:**
   - If overlay capacity is reached, fail incoming write IRPs with `STATUS_DISK_FULL` rather than corrupting memory or causing an unhandled driver bugcheck.

---

## 3. Session 0 System Service (`OpenUWFService`) Rules

1. **Privilege Isolation & IPC Security:**
   - The Named Pipe (`\\.\pipe\OpenUWF_IPC`) must strictly define DACLs permitting only `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`.
   - Validate client credentials using challenge-response authentication with salted SHA-256 tokens.
2. **Session Boundaries:**
   - As a Session 0 service, never attempt to interact directly with the desktop or display GUI elements directly (avoid Session 0 isolation violations).
   - User notifications must be dispatched through standard Windows Toast notifications or by messaging the user-mode GUI running in Session 1+.

---

## 4. User-Mode UI (`winsafe`) Rules

1. **Native Win32 Idioms:**
   - Use `winsafe` windows, dialogs, and controls.
   - Do not spin or poll in event loops. Rely on message-driven Win32 events (`WM_COMMAND`, `WM_NOTIFY`, custom IPC notifications).
2. **Resource Management:**
   - Ensure proper cleanup of Win32 GDI handles, window hooks, and hotkey registrations (`UnregisterHotKey`) on exit.
3. **Stealth Operation:**
   - When running in background mode, hide from the taskbar and task switcher until invoked by `Ctrl + Alt + Shift + U` or the administrative launcher.
