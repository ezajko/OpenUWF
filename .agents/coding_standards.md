# OpenUWF Coding Standards & Safety Guidelines

**Author:** Ernedin Zajko <ezajko@root.ba>  

---

## 1. Core Engineering Principles

### 1.1 Idiomatic & Safe Rust
1. **Safe Rust Default:**
   - User-mode crates (`openuwf-protocol`, `openuwf-service`, `ouwfctl`, `openuwf-ui`) must strictly enforce `#![forbid(unsafe_code)]` unless interacting with necessary low-level Win32 FFI boundaries.
   - Any FFI boundary must encapsulate `unsafe` within safe, idiomatic Rust wrappers exposing clean, typed interfaces.
2. **Kernel Safety (`openuwf-driver`):**
   - Kernel code is inherently `#[no_std]`.
   - Every `unsafe` block must be preceded by an explicit `// SAFETY:` comment block that proves:
     - All raw pointers are non-null, aligned, and point to valid memory for the duration of the call.
     - The current processor IRQL meets the API requirements (e.g. `PASSIVE_LEVEL` vs. `DISPATCH_LEVEL`).
     - Memory Descriptor Lists (MDLs) and buffer locks are correctly established and released.
3. **Type-Driven Domain Modeling:**
   - Avoid primitive obsession. Use newtypes and strongly-typed enums:
     ```rust
     #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
     pub struct SectorLba(pub u64);

     #[derive(Debug, Clone, Copy, PartialEq, Eq)]
     pub struct CacheSlotIndex(pub u32);

     #[derive(Debug, Clone, Copy, PartialEq, Eq)]
     pub struct VolumeIndex(pub u16);
     ```
4. **Error Handling Architecture:**
   - In library crates (`openuwf-protocol`): use `thiserror` to define precise, strongly-typed error enums.
   - In binaries (`ouwfctl`, `OpenUWFService`): use structured error types or `anyhow` for top-level operational reporting.
   - **Never call `.unwrap()` or `.expect()` in production paths.** Session 0 and Ring 0 code must never panic; all errors must map deterministically to `Result<T, E>` or `NTSTATUS`.

---

## 2. Zero Hardcoding & Configuration Architecture

1. **Rule of Universal Configurability:**
   - **Never hardcode values.** This applies to:
     - Named pipe paths (e.g., `\\.\pipe\OpenUWF_IPC` must be configurable, with a default constant provided).
     - Buffer sizes, timeout durations, retry counts, polling intervals.
     - Overlay thresholds (e.g. 80% warning, 92% critical reboot).
     - File paths, swap file paths (`C:\openuwf_swap.bin`), registry keys.
2. **Configuration Struct Pattern:**
   Every subsystem must expose its configuration via typed structs supporting serde serialization and `Default`:
   ```rust
   #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
   pub struct OverlayThresholdConfig {
       pub warning_threshold_percent: u8,
       pub critical_reboot_threshold_percent: u8,
       pub poll_interval_ms: u64,
   }

   impl Default for OverlayThresholdConfig {
       fn default() -> Self {
           Self {
               warning_threshold_percent: 80,
               critical_reboot_threshold_percent: 92,
               poll_interval_ms: 2000,
           }
       }
   }
   ```
3. **Validation on Load:**
   All configuration inputs must implement a `validate(&self) -> Result<(), ConfigError>` method to reject out-of-bounds or contradictory settings on startup.

---

## 3. Kernel Mode (`openuwf-driver`) Invariants

1. **Memory Allocations:**
   - Use `ExAllocatePool2` with `POOL_FLAG_NON_PAGED` (NX non-paged pool).
   - Track and guard all kernel pool allocations to eliminate leaks.
2. **Panic Policy:**
   - The driver profile must specify `panic = "abort"`.
   - Because a kernel panic results in an immediate blue screen bugcheck (`KMODE_EXCEPTION_NOT_HANDLED`), all fallible operations must be gracefully propagated as `NTSTATUS` failure codes.
3. **IRQL Constraints:**
   - Always document the execution IRQL.
   - Paging file operations and synchronous storage IRP forwarding must observe proper IRQL limits (`PASSIVE_LEVEL` for synchronous waits; asynchronous completions for `DISPATCH_LEVEL`).
4. **Saturation Guard:**
   - When hybrid overlay storage (Tier 1 RAM + Tier 2 Disk Swap) reaches 100% capacity, incoming write IRPs must fail cleanly with `STATUS_DISK_FULL`. Under no circumstance should the driver over-allocate or corrupt kernel structures.

---

## 4. Session 0 System Service & IPC Standards

1. **Security Descriptor & DACL Enforcement:**
   - The Named Pipe IPC endpoint must create a restrictive Security Descriptor permitting access *only* to:
     - `NT AUTHORITY\SYSTEM` (Full Control).
     - `BUILTIN\Administrators` (Full Control).
   - Unprivileged user sessions must be rejected at the transport layer (`STATUS_ACCESS_DENIED`).
2. **Challenge-Response Authentication:**
   - Administrative commands require an authenticated session token obtained via salted PBKDF2-HMAC-SHA256 challenge-response (`IpcRequest::RequestAuthChallenge` -> `IpcResponse::AuthChallenge` -> `IpcRequest::AuthResponse`) unless `AuthConfig.allow_elevated_admin_bypass == true` and caller identity is a verified elevated Administrator.
   - Missing/unconfigured passphrase verifiers fail closed (`OuwfError::AuthenticationFailed`). Tokens must have an explicit, configurable Time-To-Live (TTL, default: 15 minutes).
3. **Session 0 Isolation:**
   - Never invoke interactive UI functions from Session 0.
   - Inter-session messaging (to Session 1+) must occur via Windows Toast notifications (`WTSSendMessageW`) or via Named Pipe events received by `OpenUWF-UI.exe`.

---

## 5. User-Mode UI (`winsafe`) Standards

1. **Event-Driven Win32 Architecture:**
   - The UI must rely strictly on standard Win32 message queues. Polling loops are strictly prohibited.
   - Register the global administrative hotkey (`RegisterHotKey`) for `Ctrl + Alt + Shift + U`.
   - Ensure clean unregistration of all hotkeys, hooks, and window classes upon termination.
2. **Minimal Footprint:**
   - In stealth mode (running in background waiting for hotkey), the application must consume 0% CPU and hide from task switcher and taskbar.
