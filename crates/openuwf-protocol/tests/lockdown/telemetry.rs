//! Fleet Telemetry Packet & Remote Command Roundtrip Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use openuwf_protocol::lockdown::LockdownProfile;
use openuwf_protocol::telemetry::RemoteCommandResult;
use openuwf_protocol::{
    FleetHeartbeatPacket, OpenUwfConfig, RemoteFleetCommand, SignedCommandEnvelope,
    TelemetryConfig, FLEET_TELEMETRY_SCHEMA_VERSION,
};

#[test]
fn test_telemetry_config_defaults_and_validation() {
    let cfg = TelemetryConfig::default();
    assert!(!cfg.beacon_enabled);
    assert_eq!(cfg.beacon_port, 9876);
    assert_eq!(cfg.heartbeat_interval_seconds, 30);
    assert!(cfg.validate().is_ok());

    let mut bad = TelemetryConfig::default();
    bad.beacon_enabled = true;
    bad.beacon_port = 0;
    assert!(bad.validate().is_err());

    let mut bad_interval = TelemetryConfig::default();
    bad_interval.heartbeat_interval_seconds = 1;
    assert!(bad_interval.validate().is_err());

    let mut bad_skew = TelemetryConfig::default();
    bad_skew.max_replay_skew_seconds = 2;
    assert!(bad_skew.validate().is_err());

    let mut bad_dest = TelemetryConfig::default();
    bad_dest.beacon_enabled = true;
    bad_dest.multicast_group = String::new();
    assert!(bad_dest.validate().is_err());

    assert!(OpenUwfConfig::default().validate().is_ok());
}

#[test]
fn test_heartbeat_packet_and_signed_envelope_roundtrip() {
    let packet = FleetHeartbeatPacket {
        schema_version: FLEET_TELEMETRY_SCHEMA_VERSION,
        hostname: String::from("LAB-PC-01"),
        ip_address: String::from("10.10.20.101"),
        mac_address: String::from("00:15:5D:01:2A:8C"),
        filter_state: String::from("FROZEN"),
        thaw_reboots_remaining: 0,
        tier1_ram_pct: 18.5,
        tier2_disk_pct: 2.0,
        lockdown_state: String::from("LOCKED"),
        active_profile: Some(String::from("academic-exam")),
        timestamp_utc: 1_700_000_000,
        uptime_seconds: 1200,
    };

    let json = serde_json::to_string(&packet).unwrap();
    let decoded: FleetHeartbeatPacket = serde_json::from_str(&json).unwrap();
    assert_eq!(packet, decoded);

    let env = SignedCommandEnvelope {
        command: RemoteFleetCommand::ThawForReboots { count: 2 },
        issued_at_utc: 1_700_000_050,
        nonce: 42,
        signer_key_id: String::from("console-root-1"),
        signature_hex: String::from("deadbeef"),
    };
    let bytes = postcard::to_allocvec(&env).unwrap();
    let env_decoded: SignedCommandEnvelope = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(env, env_decoded);

    let cmd = RemoteFleetCommand::ApplyLockdown {
        profile: LockdownProfile::default(),
    };
    let cbytes = postcard::to_allocvec(&cmd).unwrap();
    let cdecoded: RemoteFleetCommand = postcard::from_bytes(&cbytes).unwrap();
    assert_eq!(cdecoded, cmd);

    let res = RemoteCommandResult {
        accepted: true,
        message: String::from("ok"),
        telemetry: None,
    };
    let rbytes = postcard::to_allocvec(&res).unwrap();
    let rdecoded: RemoteCommandResult = postcard::from_bytes(&rbytes).unwrap();
    assert_eq!(rdecoded, res);
}

#[test]
fn test_telemetry_config_replay_limits_validation() {
    let mut bad_future = TelemetryConfig::default();
    bad_future.max_replay_skew_seconds = 30;
    bad_future.max_future_skew_seconds = 31;
    assert!(bad_future.validate().is_err());

    let mut bad_cap = TelemetryConfig::default();
    bad_cap.max_tracked_nonces = 0;
    assert!(bad_cap.validate().is_err());
}
