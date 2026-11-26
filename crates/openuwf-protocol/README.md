# `openuwf-protocol`

Shared binary contracts, IPC framing, and validated configuration schemas for OpenUWF.

## Problem

The kernel driver (`openuwf-driver`), Session 0 service (`openuwf-service`), CLI (`ouwfctl`), and GUI (`openuwf-ui`) run in separate privilege rings and processes. They need a single source of truth for IOCTL codes, C-layout buffers, IPC framing, and policy validation that compiles both in `#![no_std]` kernel mode and `std` user mode.

## Solution

- **`ioctl.rs`**: Defines `ctl_code(...)` (bitmasked `CTL_CODE` macro equivalent), all 10 `IOCTL_OUWF_*` constants, `#[repr(C)]` request/reply structs, and the 512-byte `OuwfBootSuperblock` with IEEE 802.3 CRC32 verification and reboot countdown transitions.
- **`ipc.rs`**: Defines `IpcRequest`/`IpcResponse` enums (including `IpcRequest::WithSession` and `is_privileged()` classification) and a 16-byte little-endian frame header (`magic`, `version`, `message_type`, `payload_len`, `sequence_id`) wrapping `postcard` payloads. `decode_header` rejects zero-length and oversized frames; `decode_payload` rejects trailing-byte smuggling.
- **`config.rs`**: Typed configuration structs (`OpenUwfConfig`, `ProtectionMode`, `ThawSpaceConfig`, `ServiceConfig`, `OverlayConfig`, `WatchdogConfig`, `AuthConfig`, `MaintenanceConfig`, `LockdownConfig`, `MtlsConfig` with `FleetTransportMode`, `TelemetryConfig`) with `Default` implementations, `.validate()` checks, and case-insensitive `expand_system_path`.
- **`lockdown/`**: Declarative `LockdownProfile` and 7 subdomain policy schemas (`network`, `peripheral`, `process`, `desktop`, `environment`, `workspace`, `update`, `session`) plus `PreFlightReport` and `LockdownState`.
- **`telemetry.rs` & `error.rs`**: `TelemetryBeaconPacket`, `SignedCommandEnvelope`, `RemoteFleetCommand`, `OuwfError`, `ProtocolError`, `ConfigError`, and `LockdownError`.

## Constraints

- `#![no_std]` compatible (`alloc` only when `std` feature is disabled).
- `#![forbid(unsafe_code)]`.

## References

- [Spec 01: Protocol and Configuration](../../docs/specs/01-protocol-and-configuration.md)
- [Microsoft WDK: Defining I/O Control Codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes)
- [Postcard Wire Format](https://postcard.jamesmunns.com/)
