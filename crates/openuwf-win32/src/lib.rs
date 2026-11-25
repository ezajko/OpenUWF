//! Audited Win32/COM/WFP/SetupAPI/SCM/IOCTL FFI Isolation Crate (ADR-014)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! All user-mode `unsafe` FFI calls are strictly isolated in this crate under
//! `#![deny(unsafe_code)]` with explicit 4-point `// SAFETY:` justifications,
//! allowing `openuwf-protocol`, `openuwf-service`, `openuwf-ctl`, and
//! `openuwf-ui` to enforce `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod power;

pub use power::{
    set_thread_execution_state, ES_AWAYMODE_REQUIRED, ES_CONTINUOUS, ES_DISPLAY_REQUIRED,
    ES_SYSTEM_REQUIRED, ES_USER_PRESENT,
};
