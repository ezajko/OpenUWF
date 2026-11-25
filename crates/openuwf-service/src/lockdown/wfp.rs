//! WFP (Windows Filtering Platform) Layer 3/4 Network Containment Engine
//!
//! Author: Ernedin Zajko <ezajko@root.ba>
//!
//! Compiles declarative NetworkPolicy contracts into Layer 3/4 filter rules,
//! enforces destination whitelists, drops DoH/DoT resolvers, and isolates LAN peers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use openuwf_protocol::error::LockdownError;
use openuwf_protocol::lockdown::{NetworkPolicy, TrafficFilterMode, TransportProtocol};

use super::traits::NetworkContainmentEngine;

/// Well-known public DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) resolver IPs.
pub const DOH_DOT_PUBLIC_RESOLVERS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
];

/// Standard lateral peer-to-peer discovery ports to drop for LAN isolation.
pub const LATERAL_P2P_PORTS: &[u16] = &[
    137,  // NetBIOS Name Service
    138,  // NetBIOS Datagram Service
    5353, // mDNS Multicast DNS
    5355, // LLMNR Link-Local Multicast Name Resolution
];

/// Common VPN transport ports dropped when `block_vpn` is active.
pub const VPN_PORTS: &[u16] = &[
    500,   // IPsec IKE
    1194,  // OpenVPN Default UDP
    4500,  // IPsec NAT Traversal
    51820, // WireGuard Default UDP
];

/// Directional action evaluated by the rule compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
}

/// Compiled in-memory WFP filter rule representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFilterRule {
    pub id: u64,
    pub name: String,
    pub action: FilterAction,
    pub protocol: TransportProtocol,
    pub remote_ip: Option<IpAddr>,
    pub remote_subnet_mask: Option<u8>,
    pub remote_port: Option<u16>,
    pub weight: u16,
}

/// Status of the active WFP network containment session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WfpEngineStatus {
    pub is_active: bool,
    pub session_id: u64,
    pub sublayer_weight: u16,
    pub installed_rules_count: usize,
    pub active_mode: TrafficFilterMode,
}

/// Concrete WFP Network Containment Engine.
pub struct WfpNetworkContainmentEngine {
    state: Mutex<WfpEngineStatus>,
    rules: Mutex<Vec<CompiledFilterRule>>,
    next_rule_id: Mutex<u64>,
}

impl Default for WfpNetworkContainmentEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WfpNetworkContainmentEngine {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(WfpEngineStatus::default()),
            rules: Mutex::new(Vec::new()),
            next_rule_id: Mutex::new(1),
        }
    }

    /// Queries the live in-memory status of compiled WFP rules.
    pub fn query_status(&self) -> WfpEngineStatus {
        self.state.lock().unwrap().clone()
    }

    /// Retrieves an immutable copy of all currently installed filter rules.
    pub fn installed_rules(&self) -> Vec<CompiledFilterRule> {
        self.rules.lock().unwrap().clone()
    }

    fn allocate_rule_id(&self) -> u64 {
        let mut id = self.next_rule_id.lock().unwrap();
        let val = *id;
        *id += 1;
        val
    }

    /// Compiles a declarative `NetworkPolicy` into a concrete sequence of filter rules.
    pub fn compile_rules(
        &self,
        policy: &NetworkPolicy,
    ) -> Result<Vec<CompiledFilterRule>, LockdownError> {
        policy
            .validate()
            .map_err(|e| LockdownError::InvalidProfile(e.to_string()))?;

        if policy.mode == TrafficFilterMode::AllowAll {
            return Ok(Vec::new());
        }

        let mut compiled = Vec::new();

        // 1. Mandatory Loopback Whitelist (Preserve Localhost IPC & Services)
        compiled.push(CompiledFilterRule {
            id: self.allocate_rule_id(),
            name: String::from("Permit-Localhost-IPv4"),
            action: FilterAction::Permit,
            protocol: TransportProtocol::All,
            remote_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            remote_subnet_mask: Some(8),
            remote_port: None,
            weight: policy.wfp_sublayer_weight.saturating_add(100),
        });

        compiled.push(CompiledFilterRule {
            id: self.allocate_rule_id(),
            name: String::from("Permit-Localhost-IPv6"),
            action: FilterAction::Permit,
            protocol: TransportProtocol::All,
            remote_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            remote_subnet_mask: Some(128),
            remote_port: None,
            weight: policy.wfp_sublayer_weight.saturating_add(100),
        });

        // 2. Anti-Bypass Shield: Drop DoH/DoT Resolvers
        if policy.block_doh_dot {
            for &resolver in DOH_DOT_PUBLIC_RESOLVERS_V4 {
                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Block-DoH-{}", resolver),
                    action: FilterAction::Block,
                    protocol: TransportProtocol::Tcp,
                    remote_ip: Some(IpAddr::V4(resolver)),
                    remote_subnet_mask: Some(32),
                    remote_port: Some(443),
                    weight: policy.wfp_sublayer_weight.saturating_add(90),
                });

                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Block-DoT-{}", resolver),
                    action: FilterAction::Block,
                    protocol: TransportProtocol::Tcp,
                    remote_ip: Some(IpAddr::V4(resolver)),
                    remote_subnet_mask: Some(32),
                    remote_port: Some(853),
                    weight: policy.wfp_sublayer_weight.saturating_add(90),
                });
            }
        }

        // 3. Lateral LAN Peer-to-Peer Isolation
        if policy.isolate_lan {
            for &port in LATERAL_P2P_PORTS {
                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Block-LAN-Discovery-{}", port),
                    action: FilterAction::Block,
                    protocol: TransportProtocol::All,
                    remote_ip: None,
                    remote_subnet_mask: None,
                    remote_port: Some(port),
                    weight: policy.wfp_sublayer_weight.saturating_add(80),
                });
            }
        }

        // 4. VPN & Tunnel Suppression
        if policy.block_vpn {
            for &port in VPN_PORTS {
                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Block-VPN-Port-{}", port),
                    action: FilterAction::Block,
                    protocol: TransportProtocol::All,
                    remote_ip: None,
                    remote_subnet_mask: None,
                    remote_port: Some(port),
                    weight: policy.wfp_sublayer_weight.saturating_add(80),
                });
            }
        }

        // 5. Allowed Subnet Whitelisting
        for subnet_str in &policy.allowed_subnets {
            if let Some((ip, mask)) = Self::parse_cidr(subnet_str) {
                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Permit-Subnet-{}", subnet_str),
                    action: FilterAction::Permit,
                    protocol: TransportProtocol::All,
                    remote_ip: Some(ip),
                    remote_subnet_mask: Some(mask),
                    remote_port: None,
                    weight: policy.wfp_sublayer_weight.saturating_add(50),
                });
            }
        }

        // 6. Allowed Port Rules
        for port_rule in &policy.allowed_port_rules {
            compiled.push(CompiledFilterRule {
                id: self.allocate_rule_id(),
                name: format!("Permit-Port-{}-{}", port_rule.port, port_rule.description),
                action: FilterAction::Permit,
                protocol: port_rule.protocol,
                remote_ip: None,
                remote_subnet_mask: None,
                remote_port: Some(port_rule.port),
                weight: policy.wfp_sublayer_weight.saturating_add(40),
            });
        }

        // 7. Internal DNS Servers Whitelisting
        for dns_str in &policy.internal_dns_servers {
            if let Ok(ip) = dns_str.parse::<IpAddr>() {
                compiled.push(CompiledFilterRule {
                    id: self.allocate_rule_id(),
                    name: format!("Permit-InternalDNS-{}", dns_str),
                    action: FilterAction::Permit,
                    protocol: TransportProtocol::All,
                    remote_ip: Some(ip),
                    remote_subnet_mask: match ip {
                        IpAddr::V4(_) => Some(32),
                        IpAddr::V6(_) => Some(128),
                    },
                    remote_port: Some(53),
                    weight: policy.wfp_sublayer_weight.saturating_add(70),
                });
            }
        }

        // 8. Default Outbound Quarantine Catch-All
        if policy.mode == TrafficFilterMode::BlockAllExceptWhitelist {
            compiled.push(CompiledFilterRule {
                id: self.allocate_rule_id(),
                name: String::from("Default-Drop-Outbound"),
                action: FilterAction::Block,
                protocol: TransportProtocol::All,
                remote_ip: None,
                remote_subnet_mask: None,
                remote_port: None,
                weight: policy.wfp_sublayer_weight.saturating_sub(100),
            });
        }

        Ok(compiled)
    }

    /// Parses a CIDR string (e.g. "10.20.0.0/16") into an IP and prefix length.
    fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() == 2 {
            let ip = parts[0].parse::<IpAddr>().ok()?;
            let mask = parts[1].parse::<u8>().ok()?;
            let max_mask = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if mask <= max_mask {
                return Some((ip, mask));
            }
        } else if let Ok(ip) = cidr.parse::<IpAddr>() {
            let mask = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            return Some((ip, mask));
        }
        None
    }
}

impl NetworkContainmentEngine for WfpNetworkContainmentEngine {
    fn apply_policy(&mut self, policy: &NetworkPolicy) -> Result<(), LockdownError> {
        let compiled = self.compile_rules(policy)?;

        // Apply rules in memory
        let mut rules_guard = self.rules.lock().unwrap();
        *rules_guard = compiled;

        let mut status = self.state.lock().unwrap();
        status.is_active = policy.mode != TrafficFilterMode::AllowAll;
        status.session_id = 0x5746_505F_5345_5331; // "WFP_SES1"
        status.sublayer_weight = policy.wfp_sublayer_weight;
        status.installed_rules_count = rules_guard.len();
        status.active_mode = policy.mode;

        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        self.rules.lock().unwrap().clear();

        let mut status = self.state.lock().unwrap();
        status.is_active = false;
        status.session_id = 0;
        status.installed_rules_count = 0;
        status.active_mode = TrafficFilterMode::AllowAll;

        Ok(())
    }
}
