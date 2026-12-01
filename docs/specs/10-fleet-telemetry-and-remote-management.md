# Technical Specification 10: Fleet Telemetry, UDP Discovery Beacon & mTLS 1.3 Remote Management

**Project:** OpenUWF (Open-Source Unified Write Filter & Workstation Lifecycle Suite)  
**Author:** Ernedin Zajko `<ezajko@root.ba>`  
**Status:** Approved Formal Specification (Milestone 6 — Task 6.1)  
**Safety Policy:** `#![forbid(unsafe_code)]` across `openuwf-protocol`, `openuwf-service`, and `openuwf-ctl`

---

## 1. Overview & Objectives

This specification defines the lightweight fleet telemetry and authenticated remote management subsystem for OpenUWF workstations:
1. **UDP Discovery & Heartbeat Beacon (`UdpTelemetryBeacon`):** Periodically emits compact JSON status packets over UDP multicast or configured unicast targets so lab consoles discover and monitor workstation state without heavy polling agents.
2. **mTLS 1.3 Remote Management Server (`MtlsManagementServer`):** Listens on `MtlsConfig.listen_port` (default `8443`), enforces mutual TLS client certificate verification against `ca_certificate_path` and `allowed_client_common_names`, and dispatches authenticated remote commands.
3. **Anti-Replay & Signed Command Envelope (`SignedCommandEnvelope`):** Protects remote commands against replay attacks and spoofing via monotonic nonces, bounded UTC timestamp skew (`max_replay_skew_seconds`), and pluggable cryptographic signature verification (`SignatureVerifier`; currently `KeyedSha256Verifier` implements RFC 2104 HMAC-SHA256, with Ed25519 planned as a future extension).

---

## 2. Configuration Contracts (Zero Hardcoding)

### 2.1 `TelemetryConfig`
Added to `OpenUwfConfig` (`crates/openuwf-protocol/src/config.rs`) with `#[serde(default)]`:

```rust
pub struct TelemetryConfig {
    pub beacon_enabled: bool,
    pub multicast_group: String,            // Default: "239.255.79.85"
    pub beacon_port: u16,                   // Default: 9876
    pub unicast_targets: Vec<String>,       // Optional explicit console "ip:port" targets
    pub heartbeat_interval_seconds: u64,    // Default: 30 (>= 5)
    pub max_replay_skew_seconds: u64,       // Default: 60 (>= 5)
    pub max_future_skew_seconds: u64,       // Default: 5 (<= max_replay_skew_seconds)
    pub max_tracked_nonces: usize,          // Default: 65536 (>= 1)
}
```

### 2.2 `MtlsConfig` & `FleetTransportMode`
Defined in `crates/openuwf-protocol/src/config.rs`, extended with:
- `listen_address: String` (`#[serde(default = "default_mtls_listen_address")]`, default `"0.0.0.0"`).
- `transport_mode: FleetTransportMode` (`Disabled` | `PskAead` | `Mtls`, default `Disabled`).
- `psk_key_path: String` (`#[serde(default = "default_psk_key_path")]`, default `r"%ProgramData%\OpenUWF\fleet.key"`).

Workflow selection:
- **`Disabled`** (standalone kiosks & AD/WinRM labs): No TCP fleet listener is opened in `OpenUwfService::spawn_telemetry_loops()` (even if `mtls.enabled == true`), and `MtlsManagementServer::serve_on_listener` refuses connections without opening a cleartext channel (cleartext loopback tests must invoke explicit test-only APIs).
- **`PskAead`** (non-domain / Linux-administered classrooms without PKI): Uses a single 256-bit pre-shared key (`ChaCha20-Poly1305` AEAD via `chacha20poly1305`) with a **96-bit CSPRNG random nonce** (`getrandom`, never predictable timestamp/counter combinations) and domain-bound authenticated header/AAD:
  - Request frame: `[u32 total_len_le][u8 version=1][u64 issued_at_utc_le][u16 key_id_len_le][key_id (<= 256B)][12B random nonce][ciphertext + 16B tag]`
  - Request AAD: `b"OUWF-PSK-AEAD-V1-REQ" || version || key_id_len_le || signer_key_id || issued_at_utc_le`; server rejects frames whose decrypted envelope mismatches the authenticated header `signer_key_id` or `issued_at_utc`.
  - Response frame: `[u32 total_len_le][u8 version=1][12B random nonce][ciphertext + 16B tag]` using response AAD `b"OUWF-PSK-AEAD-V1-RES" || version || key_id_len_le || signer_key_id || issued_at_utc_le`.
- **`Mtls`** (enterprise routed fleets with MDM/ADCS PKI): Full `rustls` mutual TLS 1.3 with X.509 client certificate verification (`require_client_cert` + `allowed_client_common_names`).

---

## 3. Wire Contracts (`crates/openuwf-protocol/src/telemetry.rs`)

### 3.1 `FleetHeartbeatPacket`
```rust
pub struct FleetHeartbeatPacket {
    pub schema_version: u16,
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub filter_state: String,               // "FROZEN" | "THAWED"
    pub thaw_reboots_remaining: u32,
    pub tier1_ram_pct: f32,
    pub tier2_disk_pct: f32,
    pub lockdown_state: String,             // "UNLOCKED" | "LOCKED" | "BREAK_GLASS" | ...
    pub active_profile: Option<String>,
    pub timestamp_utc: u64,
    pub uptime_seconds: u64,
}
```

### 3.2 `RemoteFleetCommand` & `SignedCommandEnvelope`
```rust
pub enum RemoteFleetCommand {
    QueryTelemetry,
    SetProtection { enable: bool, immediate: bool },
    ThawForReboots { count: u32 },
    ApplyLockdown { profile: LockdownProfile },
    ReleaseLockdown { auth_token: Option<String> },
    RebootWorkstation { delay_seconds: u32 },
}

pub struct SignedCommandEnvelope {
    pub command: RemoteFleetCommand,
    pub issued_at_utc: u64,
    pub nonce: u64,
    pub signer_key_id: String,
    pub signature_hex: String,
}
```

---

## 4. Service Architecture (`crates/openuwf-service/src/telemetry/`)

1. **`UdpTelemetryBeacon`:**
   - Captures live state from `WriteFilterBackend` (`get_status()`, `get_overlay_telemetry()`) and `LockdownCoordinator` (`current_state()`, `active_profile()`).
   - Serializes `FleetHeartbeatPacket` to JSON and transmits over `std::net::UdpSocket` to `unicast_targets`, or falls back to `multicast_group:beacon_port` when `unicast_targets` is empty.
2. **`ReplayGuard`:**
   - Rejects any `SignedCommandEnvelope` whose age exceeds `max_replay_skew_seconds` (`now_utc - issued_at_utc > max_replay_skew_seconds`), whose future clock skew exceeds `max_future_skew_seconds` (`issued_at_utc - now_utc > max_future_skew_seconds`, preventing 2x lifetime skew expansion), whose `nonce` was already seen inside the window, or when active entries reach `max_tracked_nonces` (fail-closed DoS cap without evicting active nonces).
3. **`MtlsManagementServer`:**
   - Validates `MtlsConfig` (note: `MtlsConfig::validate()` requires `ca_certificate_path`/`server_certificate_path`/`server_private_key_path` whenever `enabled == true` and `transport_mode != PskAead`, even if `transport_mode == Disabled`) and validates client certificate identity (`ClientCertIdentity { common_name, fingerprint_sha256 }`) extracted via strict ASN.1 DER traversal of `Certificate -> TBSCertificate -> subject` (`OID 2.5.4.3`) against `allowed_client_common_names` **only** when `transport_mode == FleetTransportMode::Mtls` and `require_client_cert` is true (`issuer` and trailing X.509 extensions are never parsed for CN).
   - Reads newline-delimited JSON lines on TCP and mTLS streams using bounded reads capped at `max_frame_bytes` (`openuwf-service` passes `ServiceConfig.max_frame_size_bytes` [default `16 MiB`], overriding `MtlsManagementServer::new`'s internal `1 MiB` default `MAX_PSK_FRAME_LEN`, while `openuwf-ctl` currently hardcodes `MAX_PSK_FRAME_LEN = 1 MiB` on client reads).
   - Verifies envelope signature via `SignatureVerifier` (`KeyedSha256Verifier` implements **RFC 2104 HMAC-SHA256** over domain-separated canonical fields `b"OUWF-CMD-HMAC-V1" || issued_at_utc (u64 LE) || nonce (u64 LE) || len(signer_key_id) (u32 LE) || signer_key_id || len(postcard(command)) (u32 LE) || postcard(command)` and **fails closed** returning `false` whenever `secret_key` / `OUWF_FLEET_KEY` is empty).
   - Dispatches validated commands (`QueryTelemetry`, `SetProtection`, `ThawForReboots`, `ApplyLockdown`, `ReleaseLockdown`) to `WriteFilterBackend` / `LockdownCoordinator` and returns `RemoteCommandResult` (`RebootWorkstation` currently returns `accepted: true` as a host stub; OS shutdown callout is `[Deferred: Batch 5 / R-03]`).

---

## 5. Verification & Test Plan

1. **Protocol Tests:** `TelemetryConfig` validation (port 0, interval < 5s, empty multicast when enabled), `FleetHeartbeatPacket` & `SignedCommandEnvelope` JSON/Postcard round-trips.
2. **UDP Beacon Tests:** Real loopback `UdpSocket` bind + `emit_once()` receiving and deserializing `FleetHeartbeatPacket`.
3. **mTLS & Anti-Replay Tests:** Client CN allowlist rejection/acceptance, expired timestamp rejection, duplicate nonce replay rejection, invalid signature rejection, and nominal command dispatch (`ThawForReboots`, `ApplyLockdown`, `QueryTelemetry`).
