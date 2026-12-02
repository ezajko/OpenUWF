//! OpenUWF Protocol & Shared Types
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Provides the shared binary ABI contracts (`#[repr(C)]`), Win32 IOCTL definitions,
//! Session 0 Named Pipe IPC wire protocol, and typed configuration schemas for OpenUWF.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod auth;
pub mod config;
pub mod error;
pub mod ioctl;
pub mod ipc;
pub mod lockdown;
pub mod telemetry;

// Re-export primary types for ergonomic usage
#[cfg(feature = "std")]
pub use auth::{
    compute_auth_response_mac, compute_challenge_proof, hmac_sha256, pbkdf2_hmac_sha256,
};
pub use auth::{
    PassphraseVerifier, AUTH_DOMAIN_SEPARATOR, AUTH_SALT_LEN, AUTH_VERIFIER_SCHEME,
    DEFAULT_CHALLENGE_TTL_SECONDS, DEFAULT_MAX_PASSWORD_STDIN_BYTES, DEFAULT_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS,
};
#[cfg(feature = "std")]
pub use config::expand_system_path;
pub use config::{
    AuthConfig, LockdownConfig, MaintenanceConfig, MtlsConfig, OpenUwfConfig, OverlayConfig,
    ProtectionMode, ServiceConfig, TelemetryConfig, ThawSpaceConfig, WatchdogConfig,
};
pub use error::{ConfigError, LockdownError, OuwfError, ProtocolError};
pub use ioctl::{
    crc32_ieee, ctl_code, OuwfAntiTamperReq, OuwfBasicReply, OuwfBootSuperblock, OuwfExtentReq,
    OuwfOverlayConfigReq, OuwfOverlayStatsReply, OuwfSetStateReq, OuwfStatusReply,
    OuwfSwapConfigReq, OuwfSwapExtentDescriptor, FILE_ANY_ACCESS, FILE_DEVICE_OPENUWF,
    FILE_READ_DATA, FILE_READ_WRITE_ACCESS, FILE_WRITE_DATA, IOCTL_OUWF_ADD_PASSTHROUGH_EXTENT,
    IOCTL_OUWF_COMMIT_EXTENTS, IOCTL_OUWF_GET_OVERLAY_STATS, IOCTL_OUWF_GET_STATUS,
    IOCTL_OUWF_READ_SUPERBLOCK, IOCTL_OUWF_SET_ANTITAMPER, IOCTL_OUWF_SET_NEXT_STATE,
    IOCTL_OUWF_SET_OVERLAY_CONFIG, IOCTL_OUWF_SET_SWAP_EXTENTS, IOCTL_OUWF_WRITE_SUPERBLOCK,
    METHOD_BUFFERED, OUWF_PROTOCOL_MAGIC, OUWF_PROTOCOL_VERSION, OUWF_SUPERBLOCK_MAGIC,
    OUWF_SUPERBLOCK_VERSION,
};
pub use ipc::{
    decode_header, decode_payload, encode_frame, FilterStatusDto, IpcHeader, IpcMessageType,
    IpcRequest, IpcResponse, OverlayTelemetryDto, VolumeStatusDto, OUWF_IPC_FRAME_HEADER_SIZE,
    OUWF_IPC_MAGIC, OUWF_IPC_VERSION,
};
pub use lockdown::{
    BreakGlassAuthMethod, DesktopPolicy, DisplayTopologyPolicy, EnvironmentPolicy,
    ExecutionContainmentMode, ExecutionPolicy, LockdownProfile, LockdownState, MonitoredBinary,
    NetworkPolicy, PeripheralPolicy, PortRule, PostSessionAction, PreFlightCheckItem,
    PreFlightReport, SessionPolicy, SessionTickOutcome, SessionViolation, TrafficFilterMode,
    TransportProtocol, UpdatePolicy, WorkspacePolicy,
};
pub use telemetry::{
    FleetHeartbeatPacket, RemoteCommandResult, RemoteFleetCommand, SignedCommandEnvelope,
    FLEET_TELEMETRY_SCHEMA_VERSION,
};
