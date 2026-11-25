# `openuwf-win32`

Audited Win32, COM, WFP, SetupAPI, and IOCTL FFI isolation crate for OpenUWF.

## Problem

User-mode crates (`openuwf-service`, `openuwf-ctl`, `openuwf-ui`) enforce `#![forbid(unsafe_code)]`, yet Windows system management requires Win32 API calls (`SetThreadExecutionState`, Named Pipe DACL setup, `DeviceIoControl`, WFP/SetupAPI/Core Audio hooks).

## Solution

`openuwf-win32` centralizes all user-mode `unsafe` FFI calls behind safe, typed wrappers under `#![deny(unsafe_code)]`. On non-Windows hosts, safe stub fallbacks allow cross-platform compilation and unit testing of upper layers.

- **`power.rs`**: Safe wrapper around `SetThreadExecutionState` (`ES_CONTINUOUS`, `ES_DISPLAY_REQUIRED`, `ES_SYSTEM_REQUIRED`) used by `Win32EnvironmentGuardEngine`.

## Constraints

- `#![deny(unsafe_code)]` at crate root; every `unsafe` block requires a 4-point `// SAFETY:` justification.

## References

- [Microsoft Win32: `SetThreadExecutionState`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate)
- [Microsoft Win32: `DeviceIoControl`](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol)
