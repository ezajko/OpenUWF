//! WFP Network Containment Engine Tests
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

use std::net::{IpAddr, Ipv4Addr};

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{NetworkPolicy, PortRule, TrafficFilterMode, TransportProtocol};
use openuwf_service::lockdown::traits::NetworkContainmentEngine;
use openuwf_service::lockdown::wfp::{
    FilterAction, WfpNetworkContainmentEngine, DOH_DOT_PUBLIC_RESOLVERS_V4,
    DOH_DOT_PUBLIC_RESOLVERS_V6,
};
use openuwf_service::lockdown::MockNetworkEngine;

#[test]
fn test_wfp_engine_default_state() {
    let engine = WfpNetworkContainmentEngine::new();
    let status = engine.query_status();
    assert!(!status.is_active);
    assert_eq!(status.installed_rules_count, 0);
    assert_eq!(status.active_mode, TrafficFilterMode::AllowAll);
    assert!(engine.installed_rules().is_empty());
}

#[test]
fn test_wfp_compile_allow_all_mode() {
    let mut engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::AllowAll,
        ..Default::default()
    };

    assert!(engine.apply_policy(&policy).is_ok());
    let status = engine.query_status();
    assert!(!status.is_active);
    assert_eq!(status.installed_rules_count, 0);
}

#[test]
fn test_wfp_compile_strict_whitelist_mode() {
    let mut engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("lms.university.edu")],
        allowed_subnets: vec![String::from("10.20.0.0/16")],
        allowed_port_rules: vec![PortRule {
            protocol: TransportProtocol::Tcp,
            port: 443,
            description: String::from("HTTPS"),
        }],
        block_doh_dot: true,
        isolate_lan: true,
        block_vpn: true,
        internal_dns_servers: vec![String::from("10.20.0.2")],
        wfp_sublayer_weight: 0x8000,
        ..Default::default()
    };

    assert!(engine.apply_policy(&policy).is_ok());
    let status = engine.query_status();
    assert!(status.is_active);
    assert_eq!(
        status.active_mode,
        TrafficFilterMode::BlockAllExceptWhitelist
    );
    assert!(status.installed_rules_count > 20);

    let rules = engine.installed_rules();

    // Verify Loopback Whitelist
    assert!(rules.iter().any(|r| r.name == "Permit-Localhost-IPv4"
        && r.action == FilterAction::Permit
        && r.remote_ip == Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))));

    // Verify DoH/DoT Block Rules
    for resolver in DOH_DOT_PUBLIC_RESOLVERS_V4 {
        assert!(rules
            .iter()
            .any(|r| r.name == format!("Block-DoH-{}", resolver)
                && r.action == FilterAction::Block
                && r.remote_port == Some(443)));
        assert!(rules
            .iter()
            .any(|r| r.name == format!("Block-DoT-{}", resolver)
                && r.action == FilterAction::Block
                && r.remote_port == Some(853)));
    }

    // Verify Lateral LAN Isolation (NetBIOS, mDNS, LLMNR)
    assert!(rules.iter().any(|r| r.name == "Block-LAN-Discovery-5353"
        && r.action == FilterAction::Block
        && r.remote_port == Some(5353)));
    assert!(rules.iter().any(|r| r.name == "Block-LAN-Discovery-5355"
        && r.action == FilterAction::Block
        && r.remote_port == Some(5355)));

    // Verify VPN Port Blocking
    assert!(rules.iter().any(|r| r.name == "Block-VPN-Port-51820"
        && r.action == FilterAction::Block
        && r.remote_port == Some(51820)));
    assert!(rules.iter().any(|r| r.name == "Block-VPN-Port-1194"
        && r.action == FilterAction::Block
        && r.remote_port == Some(1194)));

    // Verify Subnet Whitelisting
    assert!(rules.iter().any(|r| r.name == "Permit-Subnet-10.20.0.0/16"
        && r.action == FilterAction::Permit
        && r.remote_subnet_mask == Some(16)));

    // Verify Internal DNS Whitelisting
    assert!(rules
        .iter()
        .any(|r| r.name == "Permit-InternalDNS-10.20.0.2"
            && r.action == FilterAction::Permit
            && r.remote_port == Some(53)));

    // Verify Default Catch-All Drop
    assert!(rules.iter().any(|r| r.name == "Default-Drop-Outbound"
        && r.action == FilterAction::Block
        && r.remote_ip.is_none()
        && r.remote_port.is_none()));
}

#[test]
fn test_wfp_weight_hierarchy() {
    let engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("lms.university.edu")],
        allowed_subnets: vec![String::from("10.0.0.0/8")],
        allowed_port_rules: vec![PortRule {
            protocol: TransportProtocol::Tcp,
            port: 443,
            description: String::from("HTTPS"),
        }],
        block_doh_dot: true,
        isolate_lan: true,
        block_vpn: true,
        internal_dns_servers: vec![String::from("10.0.0.2")],
        wfp_sublayer_weight: 1000,
        ..Default::default()
    };

    let rules = engine.compile_rules(&policy).unwrap();

    let localhost_rule = rules
        .iter()
        .find(|r| r.name == "Permit-Localhost-IPv4")
        .unwrap();
    let doh_rule = rules
        .iter()
        .find(|r| r.name.starts_with("Block-DoH"))
        .unwrap();
    let lan_rule = rules
        .iter()
        .find(|r| r.name.starts_with("Block-LAN"))
        .unwrap();
    let subnet_rule = rules
        .iter()
        .find(|r| r.name.starts_with("Permit-Subnet"))
        .unwrap();
    let catchall_rule = rules
        .iter()
        .find(|r| r.name == "Default-Drop-Outbound")
        .unwrap();

    // Priority ordering: Localhost > AntiBypass > LateralBlock > WhitelistedSubnet > DefaultDrop
    assert!(localhost_rule.weight > doh_rule.weight);
    assert!(doh_rule.weight > lan_rule.weight);
    assert!(lan_rule.weight > subnet_rule.weight);
    assert!(subnet_rule.weight > catchall_rule.weight);
}

#[test]
fn test_wfp_apply_and_clear_lifecycle() {
    let mut engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("lms.org")],
        ..Default::default()
    };

    assert!(engine.apply_policy(&policy).is_ok());
    assert!(engine.query_status().is_active);
    assert!(!engine.installed_rules().is_empty());

    assert!(engine.clear_policy().is_ok());
    assert!(!engine.query_status().is_active);
    assert!(engine.installed_rules().is_empty());
    assert!(engine.active_host_plan().nrpt_blocked_suffixes.is_empty());
}

#[test]
fn test_wfp_blocked_subnets_ports_and_host_containment_plan() {
    let mut engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockBlacklisted,
        blocked_hosts: vec![
            String::from("facebook.com"),
            String::from("https://youtube.com/shorts"),
            String::from("tiktok.com"),
        ],
        blocked_subnets: vec![String::from("198.51.100.0/24")],
        blocked_port_rules: vec![PortRule {
            port: 3389,
            protocol: TransportProtocol::Tcp,
            description: String::from("RDP"),
        }],
        block_doh_dot: true,
        ..Default::default()
    };

    engine.apply_policy(&policy).unwrap();
    let rules = engine.installed_rules();
    assert!(rules
        .iter()
        .any(|r| r.name == "Block-Subnet-198.51.100.0/24"
            && r.action == FilterAction::Block
            && r.remote_subnet_mask == Some(24)));
    assert!(rules.iter().any(|r| r.name == "Block-Port-3389-RDP"
        && r.action == FilterAction::Block
        && r.remote_port == Some(3389)));

    let plan = engine.active_host_plan();
    assert!(plan.disable_browser_doh);
    assert_eq!(
        plan.nrpt_blocked_suffixes,
        vec![String::from(".facebook.com"), String::from(".tiktok.com")]
    );
    assert_eq!(
        plan.browser_url_blocklist,
        vec![
            String::from("facebook.com"),
            String::from("https://youtube.com/shorts"),
            String::from("tiktok.com"),
        ]
    );
    assert!(plan.browser_url_allowlist.is_empty());

    // Whitelist mode compiles browser_url_blocklist = ["*"] + browser_url_allowlist
    let wl_policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("lms.example.edu")],
        block_doh_dot: true,
        ..Default::default()
    };
    let wl_plan = WfpNetworkContainmentEngine::compile_host_policies(&wl_policy);
    assert_eq!(wl_plan.browser_url_blocklist, vec![String::from("*")]);
    assert_eq!(
        wl_plan.browser_url_allowlist,
        vec![String::from("lms.example.edu")]
    );
}

#[test]
fn test_wfp_host_policy_normalization_dedup_and_allow_all() {
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockBlacklisted,
        blocked_hosts: vec![
            String::from("facebook.com"),
            String::from("HTTPS://FACEBOOK.COM:443"),
            String::from(".tiktok.com"),
            String::from("   "),
        ],
        block_doh_dot: true,
        ..Default::default()
    };
    let plan = WfpNetworkContainmentEngine::compile_host_policies(&policy);
    assert_eq!(
        plan.nrpt_blocked_suffixes,
        vec![String::from(".facebook.com"), String::from(".tiktok.com")]
    );
    assert_eq!(plan.browser_url_blocklist.len(), 3);

    // AllowAll returns empty HostContainmentPlan even with populated host lists
    let allow_all = NetworkPolicy {
        mode: TrafficFilterMode::AllowAll,
        blocked_hosts: vec![String::from("facebook.com")],
        block_doh_dot: true,
        ..Default::default()
    };
    let empty_plan = WfpNetworkContainmentEngine::compile_host_policies(&allow_all);
    assert!(empty_plan.nrpt_blocked_suffixes.is_empty());
    assert!(empty_plan.browser_url_blocklist.is_empty());
    assert!(!empty_plan.disable_browser_doh);
}

#[test]
fn test_wfp_whitelist_port_scoping_ipv6_quic_doh_and_strict_cidr() {
    let engine = WfpNetworkContainmentEngine::new();
    let policy = NetworkPolicy {
        mode: TrafficFilterMode::BlockAllExceptWhitelist,
        allowed_hosts: vec![String::from("lms.university.edu")],
        allowed_subnets: vec![String::from("10.20.0.0/16")],
        allowed_port_rules: vec![PortRule {
            protocol: TransportProtocol::Tcp,
            port: 443,
            description: String::from("HTTPS"),
        }],
        block_doh_dot: true,
        isolate_lan: true,
        block_vpn: true,
        internal_dns_servers: vec![String::from("10.20.0.2")],
        ..Default::default()
    };

    let rules = engine.compile_rules(&policy).unwrap();

    // 1. Strict whitelist MUST NOT emit any wildcard remote_ip = None Permit rules (closes 443 bypass)
    assert!(
        !rules
            .iter()
            .any(|r| r.action == FilterAction::Permit && r.remote_ip.is_none()),
        "BlockAllExceptWhitelist must never emit wildcard Permit rules without remote_ip"
    );
    assert!(rules.iter().any(|r| {
        r.action == FilterAction::Permit
            && r.remote_port == Some(443)
            && r.remote_ip == Some(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)))
    }));

    // 2. DoH/DoT/DoQ rules cover TransportProtocol::All (TCP + UDP/QUIC) and IPv6 resolvers
    assert!(rules.iter().any(|r| {
        r.action == FilterAction::Block
            && r.remote_port == Some(443)
            && r.protocol == TransportProtocol::All
            && r.remote_ip == Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
    }));
    for &v6 in DOH_DOT_PUBLIC_RESOLVERS_V6 {
        assert!(rules.iter().any(|r| {
            r.action == FilterAction::Block
                && r.remote_port == Some(443)
                && r.protocol == TransportProtocol::All
                && r.remote_ip == Some(IpAddr::V6(v6))
        }));
    }

    // 3. Invalid CIDRs / internal DNS IPs must fail closed (InvalidProfile), never silently skip
    let mut bad_allowed = policy.clone();
    bad_allowed.allowed_subnets = vec![String::from("10.0.0.999/24")];
    assert!(matches!(
        engine.compile_rules(&bad_allowed),
        Err(LockdownError::InvalidProfile(_))
    ));

    let bad_blocked = NetworkPolicy {
        mode: TrafficFilterMode::BlockBlacklisted,
        blocked_subnets: vec![String::from("not-a-cidr")],
        ..Default::default()
    };
    assert!(matches!(
        engine.compile_rules(&bad_blocked),
        Err(LockdownError::InvalidProfile(_))
    ));

    let mut bad_dns = policy.clone();
    bad_dns.internal_dns_servers = vec![String::from("bad-ip")];
    assert!(matches!(
        engine.compile_rules(&bad_dns),
        Err(LockdownError::InvalidProfile(_))
    ));

    // 4. Case-insensitive HTTPS scheme stripping for NRPT blocked suffixes
    let upper_scheme = NetworkPolicy {
        mode: TrafficFilterMode::BlockBlacklisted,
        blocked_hosts: vec![String::from("HTTPS://CHEAT.EXAMPLE.COM")],
        ..Default::default()
    };
    let host_plan = WfpNetworkContainmentEngine::compile_host_policies(&upper_scheme);
    assert_eq!(
        host_plan.nrpt_blocked_suffixes,
        vec![String::from(".cheat.example.com")]
    );
}

#[test]
fn test_wfp_block_blacklisted_mode_compilation() {
    let engine = WfpNetworkContainmentEngine::new();
    let mut net = NetworkPolicy {
        mode: TrafficFilterMode::BlockBlacklisted,
        ..Default::default()
    };
    net.blocked_hosts.push(String::from("bad.example.com"));
    assert!(engine.compile_rules(&net).is_ok());
}

#[test]
fn test_mock_network_engine_poisoned_mutex_fails_closed() {
    let mut net = MockNetworkEngine::default();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = net.applied_policy.lock().unwrap();
        panic!("intentional poison for Mutex test");
    }));
    assert!(res.is_err());
    assert!(net.apply_policy(&NetworkPolicy::default()).is_err());
    assert!(net.clear_policy().is_err());
}
