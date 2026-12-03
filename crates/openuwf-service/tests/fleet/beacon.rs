//! Fleet UDP Telemetry Beacon Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openuwf_protocol::{FleetHeartbeatPacket, TelemetryConfig};
use openuwf_service::backend::MockWriteFilterBackend;
use openuwf_service::UdpTelemetryBeacon;

use crate::common::{create_test_beacon, create_test_coordinator};

#[test]
fn test_udp_telemetry_beacon_loopback_emit_and_receive() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let local_addr = listener.local_addr().unwrap();

    let cfg = TelemetryConfig {
        beacon_enabled: true,
        unicast_targets: vec![local_addr.to_string()],
        ..Default::default()
    };

    let backend = Arc::new(MockWriteFilterBackend::default());
    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = UdpTelemetryBeacon::new(
        cfg,
        backend,
        coord,
        String::from("LAB-PC-04"),
        String::from("127.0.0.1"),
        String::from("00:15:5D:01:2A:8C"),
    );

    let sent = beacon.emit_once().unwrap();
    assert_eq!(sent, 1);

    let mut buf = [0u8; 4096];
    let (n, _) = listener.recv_from(&mut buf).unwrap();
    let packet: FleetHeartbeatPacket = serde_json::from_slice(&buf[..n]).unwrap();
    assert_eq!(packet.hostname, "LAB-PC-04");
    assert_eq!(packet.filter_state, "FROZEN");
    assert_eq!(packet.lockdown_state, "UNLOCKED");
}

#[test]
fn test_beacon_zero_capacity_build_and_stop_loop() {
    let backend = Arc::new(MockWriteFilterBackend::default());
    {
        let mut tel = backend.overlay_telemetry.write().unwrap();
        tel.tier1_ram_max_bytes = 0;
        tel.tier2_disk_max_bytes = 0;
    }

    let coord = Arc::new(Mutex::new(create_test_coordinator()));
    let beacon = create_test_beacon(backend, coord, "HOST");
    assert!(beacon.build_packet().is_ok());

    let stop = Arc::new(AtomicBool::new(true));
    stop.store(true, Ordering::SeqCst);
    beacon.run_loop(&stop);
}
