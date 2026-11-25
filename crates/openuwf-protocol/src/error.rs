//! Error types for OpenUWF Protocol and Configuration
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::string::String;

#[cfg(feature = "std")]
use thiserror::Error;

/// Root error enumeration for OpenUWF operations.
#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum OuwfError {
    #[cfg_attr(feature = "std", error("Configuration error: {0}"))]
    Config(ConfigError),

    #[cfg_attr(feature = "std", error("Protocol error: {0}"))]
    Protocol(ProtocolError),

    #[cfg_attr(
        feature = "std",
        error("IOCTL execution failure: NTSTATUS {status:#010X}")
    )]
    IoctlFailed { status: u32 },

    #[cfg_attr(feature = "std", error("Named pipe transport error: {0}"))]
    IpcTransport(String),

    #[cfg_attr(
        feature = "std",
        error("Authentication failed: invalid passphrase or expired session")
    )]
    AuthenticationFailed,

    #[cfg_attr(
        feature = "std",
        error("Session locked out due to excessive failed authentication attempts")
    )]
    AccountLockedOut,

    #[cfg_attr(
        feature = "std",
        error("Volume '{0}:' is not available or not recognized as fixed NTFS/ReFS volume")
    )]
    InvalidVolume(char),

    #[cfg_attr(
        feature = "std",
        error("Overlay storage exhausted: write rejected with STATUS_DISK_FULL")
    )]
    OverlayExhausted,

    #[cfg_attr(
        feature = "std",
        error("WMI subsystem error: HRESULT {hresult:#010X} ({message})")
    )]
    WmiError { hresult: i32, message: String },

    #[cfg_attr(feature = "std", error("Lockdown engine error: {0}"))]
    Lockdown(LockdownError),
}

impl From<ConfigError> for OuwfError {
    fn from(err: ConfigError) -> Self {
        Self::Config(err)
    }
}

impl From<ProtocolError> for OuwfError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<LockdownError> for OuwfError {
    fn from(err: LockdownError) -> Self {
        Self::Lockdown(err)
    }
}

/// Errors originating from configuration loading and semantic validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum ConfigError {
    #[cfg_attr(feature = "std", error("Invalid configuration value: {0}"))]
    InvalidValue(&'static str),

    #[cfg_attr(
        feature = "std",
        error("Missing required configuration parameter: {0}")
    )]
    MissingRequired(&'static str),
}

/// Errors originating from wire serialization, deserialization, or framing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum ProtocolError {
    #[cfg_attr(feature = "std", error("Invalid IPC magic bytes (expected 'OUWF')"))]
    InvalidMagic,

    #[cfg_attr(feature = "std", error("Unsupported protocol version: {0}"))]
    UnsupportedVersion(u16),

    #[cfg_attr(
        feature = "std",
        error("Payload length exceeds maximum allowable frame size: {0} bytes")
    )]
    PayloadTooLarge(u32),

    #[cfg_attr(feature = "std", error("Unknown or invalid message type code: {0}"))]
    InvalidMessageType(u16),

    #[cfg_attr(feature = "std", error("Serialization error: {0}"))]
    Serialization(String),

    #[cfg_attr(feature = "std", error("Deserialization error: {0}"))]
    Deserialization(String),
}

/// Errors originating from the Workstation Lockdown Framework.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Error))]
pub enum LockdownError {
    #[cfg_attr(feature = "std", error("Lockdown profile validation failed: {0}"))]
    InvalidProfile(String),

    #[cfg_attr(
        feature = "std",
        error("Profile '{0}' was not found in profile repository")
    )]
    ProfileNotFound(String),

    #[cfg_attr(
        feature = "std",
        error("Pre-flight compliance check failed: {0} violations detected")
    )]
    PreFlightFailed(usize),

    #[cfg_attr(
        feature = "std",
        error("Subdomain '{0}' failed to enforce policy: {1}")
    )]
    EnforcementFailed(String, String),

    #[cfg_attr(
        feature = "std",
        error("State transition from '{current}' to '{target}' is illegal")
    )]
    IllegalStateTransition { current: String, target: String },

    #[cfg_attr(
        feature = "std",
        error("Invalid break-glass secret or unauthorized release attempt")
    )]
    Unauthorized,

    #[cfg_attr(feature = "std", error("Workspace scratchpad failure: {0}"))]
    WorkspaceError(String),
}
