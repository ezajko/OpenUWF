# `openuwf-ctl`

Administrative command-line client for OpenUWF (`ouwfctl.exe`).

## Problem

Administrators and deployment scripts need a scriptable interface to query filter status, manage volume protection and exclusions, schedule thaw reboots, and apply or audit lockdown profiles with deterministic exit codes and machine-readable JSON output.

## Solution

- **`cli.rs`**: `clap` parser for global flags (`--json`, `--quiet`, `--pipe`, `--timeout`, `--config`, `--password`, `--password-stdin`) and subcommands (`status`, `enable`, `disable`, `thaw`, `volume`, `commit`, `exclude`, `maintenance`, `lock`, `fleet`, `thawspace`).
- **`executor.rs`**: Validates CLI inputs (rejecting empty/whitespace paths, zero thaw reboots, invalid drive letters, malformed TOML profiles), authenticates when a passphrase is supplied (wrapping privileged requests in `IpcRequest::WithSession`), dispatches `IpcRequest`s, and maps `IpcResponse`/`OuwfError` to deterministic exit codes (`EXIT_SUCCESS = 0`, `EXIT_GENERAL_ERROR = 1`, `EXIT_AUTH_FAILED = 2`, `EXIT_IPC_UNAVAILABLE = 3`, `EXIT_INVALID_ARGUMENT = 4`, `EXIT_OVERLAY_FULL = 5`).
- **`fleet.rs`**: Cross-platform UDP beacon discovery (`discover_beacons`) and signed TCP fleet command dispatch (`build_and_sign_envelope`, `send_signed_envelope`).
- **`transport.rs`**: `IpcTransport` trait with `NamedPipeTransport` for live Windows Named Pipe IPC and mockable test transports.
- **`output.rs`**: `CliOutput<T>` and `CliErrorOutput` versioned JSON envelopes.

## Constraints

- `#![forbid(unsafe_code)]`.

## References

- [Spec 02: CLI (`ouwfctl`)](../../docs/specs/02-cli-ouwfctl.md)
- [Administrator Guide](../../docs/admin-guide.md)
