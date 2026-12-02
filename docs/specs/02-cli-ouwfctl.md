# OpenUWF Technical Specification: 02 — Administrative CLI (`ouwfctl`)

**Author:** Ernedin Zajko <ezajko@root.ba>  
**Status:** Approved Formal Specification  
**Subsystem:** `crates/ouwfctl`  
**Target:** Command-Line Management Utility for Windows 10/11 (x64) and Cross-Platform Scripting  

---

## 1. Overview & Objectives

The `ouwfctl` binary provides the scriptable, administrative command-line interface for the OpenUWF workstation lifecycle suite. It communicates with `OpenUWFService.exe` in Session 0 over the local Named Pipe (`\\.\pipe\OpenUWF_IPC`).

### Key Design Pillars
1. **Zero Hardcoding:** All communication parameters (pipe path, timeouts, retry limits, server URLs) are fully configurable via global flags or environment variables, with explicit defaults provided via `Default`.
2. **Dual-Mode Output:**
   - **Interactive Console Mode:** Formatted monospace ASCII tables, status indicators, and color-coded telemetry.
   - **Automation Mode (`--json`):** Strict, machine-readable JSON contracts adhering to versioned DTO schemas for PowerShell, Ansible, and remote orchestration.
3. **Deterministic Exit Codes:** Dedicated integer exit codes for automated pipeline scripting to distinguish between connection failures, authentication rejections, and execution errors.
4. **Testable Architecture (TDD):** The core CLI execution engine decouples argument parsing and presentation from the IPC transport via an `IpcTransport` trait, enabling 100% test coverage through in-memory mock transports on any operating system.

---

## 2. CLI Command Hierarchy & Grammar

```
ouwfctl [GLOBAL FLAGS] <COMMAND> [OPTIONS]
```

### 2.1 Global Flags

| Flag | Short | Environment Variable | Default Value | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--json` | `-j` | `OUWF_JSON` | `false` | Emits output strictly as machine-readable JSON. |
| `--quiet` | `-q` | `OUWF_QUIET` | `false` | Suppresses headers, banners, and non-error informational messages. |
| `--pipe <PATH>` | `-p` | `OUWF_PIPE_NAME` | `\\.\pipe\OpenUWF_IPC` | Target Named Pipe path for local IPC. |
| `--timeout <SECS>` | `-t` | `OUWF_TIMEOUT_SECS` | `15` | Maximum execution timeout in seconds. |
| `--config <PATH>` | `-c` | `OUWF_CONFIG_PATH` | None | Optional configuration TOML file path (`status`, `fleet`, `thawspace`). |
| `--password <PASS>` | N/A | `OUWF_PASSWORD` | None | Administrative authentication passphrase. |
| `--password-stdin` | N/A | None | `false` | Reads passphrase securely from standard input. |

### 2.2 Command Catalog

```
ouwfctl
├── status                  # Query filter state, volume status, and overlay consumption
├── enable                  # Configure write filter to enable on next boot (or immediately)
│   └── --now               # Request immediate activation without reboot (if backend permits)
├── disable                 # Configure write filter to disable on next boot (or immediately)
│   └── --now               # Request immediate deactivation without reboot
├── thaw                    # Configure system to remain thawed for N reboots
│   └── --reboots <N>       # Number of thawed reboots (default: 1)
├── volume                  # Volume protection management
│   ├── protect <DRIVE>     # Protect specified drive letter (e.g. 'C')
│   └── unprotect <DRIVE>   # Unprotect specified drive letter
├── commit <PATH>           # Commit modified file blocks directly to physical disk
├── exclude                 # Persistent file and directory exclusions
│   ├── add <PATH>          # Register path exclusion
│   └── remove <PATH>       # Remove path exclusion
├── maintenance             # Automated package lifecycle runner
│   └── run                 # Trigger immediate software update cycle
│       ├── --profile <NAME># Target meta-package or task profile (default: "default")
│       └── --timeout <SEC> # Execution timeout in seconds
└── exam                    # Classroom and kiosk lockdown mode
    ├── start               # Activate exam lockdown mode
    │   ├── --allow-url <URL># Whitelisted LMS or testing server URL
    │   └── --block-usb     # Block USB Mass Storage Class devices
    └── stop                # Deactivate exam mode and restore standard network/PnP state
```

---

## 3. Exit Code Taxonomy

To facilitate seamless integration into automation frameworks, `ouwfctl` returns explicit exit status codes:

| Code | Constant | Meaning | Remediating Action |
| :--- | :--- | :--- | :--- |
| `0` | `EXIT_SUCCESS` | Command completed successfully. | None. |
| `1` | `EXIT_GENERAL_ERROR` | Command failed due to an internal service error. | Inspect error message or service logs. |
| `2` | `EXIT_AUTH_FAILED` | Passphrase invalid, missing, or session token expired. | Provide valid `--password` or check permissions. |
| `3` | `EXIT_IPC_UNAVAILABLE` | Could not connect to `\\.\pipe\OpenUWF_IPC`. | Verify `OpenUWFService` is running in Session 0. |
| `4` | `EXIT_INVALID_ARGUMENT` | Command-line arguments failed syntactic/semantic validation. | Review argument values and CLI usage. |
| `5` | `EXIT_OVERLAY_FULL` | Operation rejected because overlay capacity is exhausted. | Reboot system or flush dirty blocks via commit. |

---

## 4. Machine-Readable JSON Schema (`--json`)

When `--json` is supplied, stdout outputs exclusively a JSON document adhering to `CliOutput<T>`:

```json
{
  "version": "1.0.0",
  "success": true,
  "exit_code": 0,
  "data": { ... },
  "error": null
}
```

On failure:
```json
{
  "version": "1.0.0",
  "success": false,
  "exit_code": 2,
  "data": null,
  "error": {
    "code": 401,
    "message": "Authentication failed: invalid administrator passphrase"
  }
}
```

### 4.1 JSON Data Payloads by Command

#### `ouwfctl status --json`
```json
{
  "version": "1.0.0",
  "success": true,
  "exit_code": 0,
  "data": {
    "backend_type": "NativeMsUwf",
    "is_currently_protected": true,
    "is_next_boot_protected": true,
    "thaw_reboots_remaining": 0,
    "uptime_seconds": 14205,
    "volumes": [
      {
        "drive_letter": "C",
        "device_path": "\\Device\\HarddiskVolume2",
        "is_protected": true,
        "active_exclusions_count": 3
      }
    ],
    "overlay": {
      "overlay_type": 2,
      "tier1_ram_used_bytes": 671088640,
      "tier1_ram_max_bytes": 1073741824,
      "tier2_disk_used_bytes": 2254857830,
      "tier2_disk_max_bytes": 21474836480,
      "usage_percentage": 10.5,
      "warning_threshold_percent": 80,
      "critical_threshold_percent": 92
    }
  },
  "error": null
}
```

---

## 5. Transport Abstraction Architecture

To support TDD without requiring a live Windows Named Pipe in CI or unit tests, `ouwfctl` abstracts IPC operations behind the `IpcTransport` trait:

```rust
use openuwf_protocol::{IpcRequest, IpcResponse, OuwfError};

pub trait IpcTransport: Send + Sync {
    fn transact(&mut self, request: &IpcRequest) -> Result<IpcResponse, OuwfError>;
}
```

### Implementations:
1. **`NamedPipeTransport` (Windows Production):** Connects to `\\.\pipe\OpenUWF_IPC` using standard file I/O (`std::fs::OpenOptions`), sending framed Postcard buffers and reading 16-byte response headers.
2. **`MockIpcTransport` (Cross-Platform Unit Testing):** In-memory mock that accepts assertions on dispatched `IpcRequest` objects and returns pre-configured `IpcResponse` payloads.

---

## 6. Verification & Test Plan

1. **CLI Parsing Tests:**
   - Validate argument parsing for all subcommands and global flags.
   - Validate default parameter fallbacks when flags are omitted.
   - Validate input constraints (e.g. single-character drive letters, non-empty commit paths).
2. **Mock IPC Execution Tests:**
   - Execute each CLI command against a `MockIpcTransport` and assert correct `IpcRequest` variant generation.
   - Validate mapping of `IpcResponse::Error` to corresponding exit codes (`EXIT_AUTH_FAILED`, `EXIT_OVERLAY_FULL`, etc.).
3. **JSON Formatting Tests:**
   - Verify `--json` output conforms to schema for all command variants.
   - Verify errors produce valid JSON with expected exit codes.

---

## 7. Architectural Revisions (2026-11-25 Audit — ADR-014)

1. **Crate Layout & Safety:**
   - Crate path is `crates/openuwf-ctl` (binary `ouwfctl`), enforcing `#![forbid(unsafe_code)]`.
2. **Command & Flag Alignment:**
   - Global flags include `-c` / `--config <PATH>` (`OUWF_CONFIG_PATH`).
   - `ouwfctl lock` (`apply`, `release`, `status`, `check`, `break-glass`, `list`) is the canonical containment grammar (`Spec 09 §8`); legacy `ouwfctl exam` was removed rather than retained as an alias.
   - `ouwfctl fleet` (`status`, `discover`, `send`) and `ouwfctl thawspace` (`status`, `init`, `attach`, `detach`) are defined for Specs 10 and 11 respectively.
   - `ouwfctl status` queries both `GetStatus` and `GetOverlayTelemetry` so `--json` and `--verbose` include live Tier 1 / Tier 2 overlay metrics, `uptime_seconds`, `protection_mode`, and (in `DeepFreeze` mode) `thaw_space_drive`.
   - `ouwfctl maintenance run` parses `--timeout <SEC>`, though `IpcRequest::TriggerMaintenance` currently forwards only `profile_name` (`timeout` propagation is unimplemented).
   - `ouwfctl thaw --reboots <N>` (short `-r`) validates `N > 0`.
3. **Authentication & `--password-stdin`:**
   - By default (`AuthConfig.allow_elevated_admin_bypass == false`), all privileged commands require `--password` / `--password-stdin` (`OUWF_PASSWORD`) passphrase challenge-response authentication (`RequestAuthChallenge` -> `AuthChallenge` -> PBKDF2-HMAC-SHA256 + HMAC-SHA256 -> `AuthResponse`). Local elevated administrators authenticate automatically via Windows Named Pipe token impersonation (`ImpersonateNamedPipeClient`) *only* when `AuthConfig.allow_elevated_admin_bypass == true`. When `--password-stdin` is passed, `ouwfctl` reads at most `DEFAULT_MAX_PASSWORD_STDIN_BYTES` (`4096` bytes) of trimmed UTF-8 passphrase input from `stdin`, failing closed with `EXIT_INVALID_ARGUMENT (4)` on EOF/empty or overlong input, and failing closed if the service has no valid passphrase verifier configured.
4. **JSON Stream & Error Code Fidelity:**
   - When `--json` is specified, **both** successes and errors are printed exclusively to `stdout` as `CliOutput<T>` (never `stderr`).
   - Currently `executor.rs` maps `IpcResponse::Error.code` (`401` -> `EXIT_AUTH_FAILED (2)`, `0x80070070` -> `EXIT_OVERLAY_FULL (5)`, other -> `EXIT_GENERAL_ERROR (1)`) and passes that mapped `exit_code` into `CliOutput::err(exit_code, message)`, so `CliOutput.error.code` (`i32`) mirrors the CLI exit code rather than preserving the raw `u32` service error code.
5. **Named Pipe Transport & Defaults:**
   - `NamedPipeTransport` increments a monotonic `sequence_id` per frame and validates `IpcMessageType::Response` + `sequence_id` via `validate_response_header()`; on Windows it currently connects via `std::fs::OpenOptions` without consuming `openuwf-win32` (`WaitNamedPipeW` + `FILE_FLAG_OVERLAPPED` `timeout_secs` enforcement is `[Deferred: Batch 5 / R-03]`).
   - CLI defaults (`pipe = \\.\pipe\OpenUWF_IPC`, `timeout = 15`) are currently declared directly in `clap` `#[arg(...)]` attributes (`Cli`), without a separate `CliConfig` struct, and `lock list` enumerates profiles from the configured `profiles_dir` directory.
