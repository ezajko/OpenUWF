//! Session 0 Named Pipe IPC Wire Protocol & Framing
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::lockdown::{LockdownProfile, LockdownState, PreFlightReport};

pub const OUWF_IPC_MAGIC: [u8; 4] = *b"OUWF";
pub const OUWF_IPC_VERSION: u16 = 1;
pub const OUWF_IPC_FRAME_HEADER_SIZE: usize = 16;
pub const OUWF_MAX_PAYLOAD_SIZE: u32 = 16 * 1024 * 1024; // 16 MB max frame size

/// Fixed 16-byte frame header for all Named Pipe communications.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub message_type: u16,
    pub payload_len: u32,
    pub sequence_id: u32,
}

const _: () = assert!(core::mem::size_of::<IpcHeader>() == OUWF_IPC_FRAME_HEADER_SIZE);
const _: () = assert!(core::mem::align_of::<IpcHeader>() == 4);

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcMessageType {
    AuthChallenge = 1,
    AuthResponse = 2,
    Request = 3,
    Response = 4,
    Notification = 5,
}

impl TryFrom<u16> for IpcMessageType {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::AuthChallenge),
            2 => Ok(Self::AuthResponse),
            3 => Ok(Self::Request),
            4 => Ok(Self::Response),
            5 => Ok(Self::Notification),
            other => Err(ProtocolError::InvalidMessageType(other)),
        }
    }
}

/// Request payloads sent from user-mode clients to Session 0 Service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum IpcRequest {
    RequestAuthChallenge,
    AuthResponse {
        challenge_nonce: [u8; 32],
        response_mac: [u8; 32],
    },
    GetStatus,
    GetOverlayTelemetry,
    SetProtection {
        enable: bool,
        immediate: bool,
    },
    ThawForReboots {
        count: u32,
    },
    ProtectVolume {
        drive_letter: char,
    },
    UnprotectVolume {
        drive_letter: char,
    },
    CommitFile {
        file_path: String,
    },
    AddExclusion {
        path: String,
    },
    RemoveExclusion {
        path: String,
    },
    TriggerMaintenance {
        profile_name: String,
    },
    ApplyLockdownProfile {
        profile: LockdownProfile,
    },
    ReleaseLockdown {
        auth_token: Option<String>,
    },
    BreakGlassLockdown {
        secret: String,
    },
    QueryLockdownStatus,
    CheckPreFlight {
        profile: LockdownProfile,
    },
    WithSession {
        session_token: [u8; 32],
        request: Box<IpcRequest>,
    },
}

impl IpcRequest {
    /// Returns `true` if the request mutates workstation, driver, or lockdown state.
    pub fn is_privileged(&self) -> bool {
        match self {
            IpcRequest::RequestAuthChallenge
            | IpcRequest::AuthResponse { .. }
            | IpcRequest::GetStatus
            | IpcRequest::GetOverlayTelemetry
            | IpcRequest::QueryLockdownStatus
            | IpcRequest::CheckPreFlight { .. }
            | IpcRequest::BreakGlassLockdown { .. } => false,
            IpcRequest::WithSession { request, .. } => request.is_privileged(),
            _ => true,
        }
    }
}

/// Response payloads returned from Session 0 Service to user-mode clients.
// `LockdownStatus` preserves the unboxed `Option<LockdownProfile>` DTO contract from Spec 09.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum IpcResponse {
    Success,
    AuthChallenge {
        challenge_nonce: [u8; 32],
        salt: [u8; 16],
        iterations: u32,
    },
    Authenticated {
        session_token: [u8; 32],
        ttl_seconds: u64,
    },
    Status(FilterStatusDto),
    OverlayTelemetry(OverlayTelemetryDto),
    LockdownStatus {
        state: LockdownState,
        active_profile: Option<LockdownProfile>,
        seconds_remaining: Option<u64>,
    },
    PreFlightReport(PreFlightReport),
    Error {
        code: u32,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterStatusDto {
    pub backend_type: String,
    pub is_currently_protected: bool,
    pub is_next_boot_protected: bool,
    pub thaw_reboots_remaining: u32,
    pub uptime_seconds: u64,
    pub volumes: Vec<VolumeStatusDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VolumeStatusDto {
    pub drive_letter: char,
    pub device_path: String,
    pub is_protected: bool,
    pub active_exclusions_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OverlayTelemetryDto {
    pub overlay_type: u32,
    pub tier1_ram_used_bytes: u64,
    pub tier1_ram_max_bytes: u64,
    pub tier2_disk_used_bytes: u64,
    pub tier2_disk_max_bytes: u64,
    pub usage_percentage: f32,
    pub warning_threshold_percent: u8,
    pub critical_threshold_percent: u8,
}

/// Serializes a typed payload with Postcard and prepends the 16-byte IPC frame header.
pub fn encode_frame<T: Serialize>(
    msg_type: IpcMessageType,
    sequence_id: u32,
    payload: &T,
) -> Result<Vec<u8>, ProtocolError> {
    let payload_bytes = postcard::to_allocvec(payload)
        .map_err(|e| ProtocolError::Serialization(alloc::format!("{e}")))?;

    if payload_bytes.len() > OUWF_MAX_PAYLOAD_SIZE as usize {
        return Err(ProtocolError::PayloadTooLarge(payload_bytes.len() as u32));
    }

    let header = IpcHeader {
        magic: OUWF_IPC_MAGIC,
        version: OUWF_IPC_VERSION,
        message_type: msg_type as u16,
        payload_len: payload_bytes.len() as u32,
        sequence_id,
    };

    let mut frame = Vec::with_capacity(OUWF_IPC_FRAME_HEADER_SIZE + payload_bytes.len());
    frame.extend_from_slice(&header.magic);
    frame.extend_from_slice(&header.version.to_le_bytes());
    frame.extend_from_slice(&header.message_type.to_le_bytes());
    frame.extend_from_slice(&header.payload_len.to_le_bytes());
    frame.extend_from_slice(&header.sequence_id.to_le_bytes());
    frame.extend_from_slice(&payload_bytes);

    Ok(frame)
}

/// Decodes and validates the fixed 16-byte frame header from raw buffer bytes.
pub fn decode_header(
    buffer: &[u8; OUWF_IPC_FRAME_HEADER_SIZE],
) -> Result<IpcHeader, ProtocolError> {
    let magic = [buffer[0], buffer[1], buffer[2], buffer[3]];
    if magic != OUWF_IPC_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }

    let version = u16::from_le_bytes([buffer[4], buffer[5]]);
    if version != OUWF_IPC_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }

    let raw_msg_type = u16::from_le_bytes([buffer[6], buffer[7]]);
    let _ = IpcMessageType::try_from(raw_msg_type)?;

    let payload_len = u32::from_le_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]);
    if payload_len == 0 {
        return Err(ProtocolError::Deserialization(alloc::string::String::from(
            "Payload length cannot be zero",
        )));
    }
    if payload_len > OUWF_MAX_PAYLOAD_SIZE {
        return Err(ProtocolError::PayloadTooLarge(payload_len));
    }

    let sequence_id = u32::from_le_bytes([buffer[12], buffer[13], buffer[14], buffer[15]]);

    Ok(IpcHeader {
        magic,
        version,
        message_type: raw_msg_type,
        payload_len,
        sequence_id,
    })
}

/// Deserializes a Postcard payload matching the validated header.
pub fn decode_payload<'a, T: Deserialize<'a>>(
    header: &IpcHeader,
    payload_bytes: &'a [u8],
) -> Result<T, ProtocolError> {
    if payload_bytes.len() != header.payload_len as usize {
        return Err(ProtocolError::Deserialization(alloc::format!(
            "Payload length mismatch: expected {} bytes, got {}",
            header.payload_len,
            payload_bytes.len()
        )));
    }

    let (val, remainder) = postcard::take_from_bytes(payload_bytes)
        .map_err(|e| ProtocolError::Deserialization(alloc::format!("{e}")))?;
    if !remainder.is_empty() {
        return Err(ProtocolError::Deserialization(alloc::format!(
            "Trailing payload bytes: {} unparsed byte(s)",
            remainder.len()
        )));
    }
    Ok(val)
}
