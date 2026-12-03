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
use openuwf_protocol::OuwfError;
use openuwf_win32::{WfpFilterAction, WfpFilterSpec, WfpSessionHandle, DEFAULT_WFP_SESSION_NAME};

use super::traits::NetworkContainmentEngine;

/// Well-known IPv4 public DNS-over-HTTPS (DoH) and DNS-over-TLS/QUIC (DoT/DoQ) resolver IPs.
pub const DOH_DOT_PUBLIC_RESOLVERS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
];

/// Well-known IPv6 public DoH / DoT / DoQ resolver IPs.
pub const DOH_DOT_PUBLIC_RESOLVERS_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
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

/// Compiled host-level DNS (NRPT) and Browser Enterprise Policy containment plan
/// derived from `NetworkPolicy` (applied via standard Windows APIs in R-03).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostContainmentPlan {
    /// Wildcard DNS suffix rules for Windows NRPT (`MSFT_DnsClientNrptRule`), e.g. `.facebook.com`.
    pub nrpt_blocked_suffixes: Vec<String>,
    /// URL/domain patterns for Edge/Chrome `URLBlocklist` (`["*"]` in whitelist mode).
    pub browser_url_blocklist: Vec<String>,
    /// URL/domain patterns for Edge/Chrome `URLAllowlist`.
    pub browser_url_allowlist: Vec<String>,
    /// Forces browser `DnsOverHttpsMode = "off"` when `block_doh_dot` is enabled.
    pub disable_browser_doh: bool,
}

/// Concrete WFP Network Containment Engine.
pub struct WfpNetworkContainmentEngine {
    state: Mutex<WfpEngineStatus>,
    rules: Mutex<Vec<CompiledFilterRule>>,
    host_plan: Mutex<HostContainmentPlan>,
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
            host_plan: Mutex::new(HostContainmentPlan::default()),
            next_rule_id: Mutex::new(1),
        }
    }

    pub fn active_host_plan(&self) -> HostContainmentPlan {
        super::lock_unpoisoned(&self.host_plan).clone()
    }

    /// Queries the live in-memory status of compiled WFP rules.
    pub fn query_status(&self) -> WfpEngineStatus {
        super::lock_unpoisoned(&self.state).clone()
    }

    /// Retrieves an immutable copy of all currently installed filter rules.
    pub fn installed_rules(&self) -> Vec<CompiledFilterRule> {
        super::lock_unpoisoned(&self.rules).clone()
    }

    fn allocate_rule_id(&self) -> u64 {
        let mut id = super::lock_unpoisoned(&self.next_rule_id);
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

        // 2. Anti-Bypass Shield: Drop DoH/DoT/DoQ (TCP & UDP QUIC on 443/853) across IPv4 & IPv6
        if policy.block_doh_dot {
            for &resolver in DOH_DOT_PUBLIC_RESOLVERS_V4 {
                for (prefix, port) in [("Block-DoH", 443), ("Block-DoT", 853)] {
                    compiled.push(CompiledFilterRule {
                        id: self.allocate_rule_id(),
                        name: format!("{prefix}-{resolver}"),
                        action: FilterAction::Block,
                        protocol: TransportProtocol::All,
                        remote_ip: Some(IpAddr::V4(resolver)),
                        remote_subnet_mask: Some(32),
                        remote_port: Some(port),
                        weight: policy.wfp_sublayer_weight.saturating_add(90),
                    });
                }
            }
            for &resolver in DOH_DOT_PUBLIC_RESOLVERS_V6 {
                for (prefix, port) in [("Block-DoH-V6", 443), ("Block-DoT-V6", 853)] {
                    compiled.push(CompiledFilterRule {
                        id: self.allocate_rule_id(),
                        name: format!("{prefix}-{resolver}"),
                        action: FilterAction::Block,
                        protocol: TransportProtocol::All,
                        remote_ip: Some(IpAddr::V6(resolver)),
                        remote_subnet_mask: Some(128),
                        remote_port: Some(port),
                        weight: policy.wfp_sublayer_weight.saturating_add(90),
                    });
                }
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

        // 5. Allowed Subnet Whitelisting (strict CIDR validation, never silent skip)
        let mut parsed_allowed_subnets = Vec::with_capacity(policy.allowed_subnets.len());
        for subnet_str in &policy.allowed_subnets {
            let (ip, mask) = Self::parse_cidr(subnet_str).ok_or_else(|| {
                LockdownError::InvalidProfile(format!(
                    "Invalid CIDR in allowed_subnets: '{subnet_str}'"
                ))
            })?;
            parsed_allowed_subnets.push((subnet_str.as_str(), ip, mask));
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

        // 6. Allowed Port Rules
        // In strict whitelist mode, NEVER emit wildcard remote_ip = None permit rules that bypass
        // IP/subnet whitelisting; scope permitted ports strictly to whitelisted subnets.
        for port_rule in &policy.allowed_port_rules {
            if policy.mode == TrafficFilterMode::BlockAllExceptWhitelist {
                for (subnet_str, ip, mask) in &parsed_allowed_subnets {
                    compiled.push(CompiledFilterRule {
                        id: self.allocate_rule_id(),
                        name: format!(
                            "Permit-Port-{}-{}-Subnet-{}",
                            port_rule.port, port_rule.description, subnet_str
                        ),
                        action: FilterAction::Permit,
                        protocol: port_rule.protocol,
                        remote_ip: Some(*ip),
                        remote_subnet_mask: Some(*mask),
                        remote_port: Some(port_rule.port),
                        weight: policy.wfp_sublayer_weight.saturating_add(40),
                    });
                }
            } else {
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
        }

        // 7. Internal DNS Servers Whitelisting (strict IP validation)
        for dns_str in &policy.internal_dns_servers {
            let ip = dns_str.parse::<IpAddr>().map_err(|_| {
                LockdownError::InvalidProfile(format!(
                    "Invalid IP address in internal_dns_servers: '{dns_str}'"
                ))
            })?;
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

        // 7b. Blocked Subnet Rules (strict CIDR validation, never fail-open on typos)
        for subnet_str in &policy.blocked_subnets {
            let (ip, mask) = Self::parse_cidr(subnet_str).ok_or_else(|| {
                LockdownError::InvalidProfile(format!(
                    "Invalid CIDR in blocked_subnets: '{subnet_str}'"
                ))
            })?;
            compiled.push(CompiledFilterRule {
                id: self.allocate_rule_id(),
                name: format!("Block-Subnet-{}", subnet_str),
                action: FilterAction::Block,
                protocol: TransportProtocol::All,
                remote_ip: Some(ip),
                remote_subnet_mask: Some(mask),
                remote_port: None,
                weight: policy.wfp_sublayer_weight.saturating_add(60),
            });
        }

        // 7c. Blocked Port Rules
        for port_rule in &policy.blocked_port_rules {
            compiled.push(CompiledFilterRule {
                id: self.allocate_rule_id(),
                name: format!("Block-Port-{}-{}", port_rule.port, port_rule.description),
                action: FilterAction::Block,
                protocol: port_rule.protocol,
                remote_ip: None,
                remote_subnet_mask: None,
                remote_port: Some(port_rule.port),
                weight: policy.wfp_sublayer_weight.saturating_add(55),
            });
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

    /// Compiles domain/URL containment policies into Windows NRPT DNS suffixes and
    /// Edge/Chrome `URLBlocklist` / `URLAllowlist` policy entries.
    pub fn compile_host_policies(policy: &NetworkPolicy) -> HostContainmentPlan {
        if policy.mode == TrafficFilterMode::AllowAll {
            return HostContainmentPlan::default();
        }

        let mut plan = HostContainmentPlan {
            disable_browser_doh: policy.block_doh_dot,
            ..Default::default()
        };

        fn strip_scheme(raw: &str) -> &str {
            if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
                &raw[8..]
            } else if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
                &raw[7..]
            } else {
                raw
            }
        }

        let extract_domain = |raw: &str| -> Option<String> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let without_scheme = strip_scheme(trimmed);
            let host_port = without_scheme.split('/').next().unwrap_or("");
            let host = host_port.split(':').next().unwrap_or("").trim();
            if host.is_empty() {
                None
            } else {
                Some(host.to_ascii_lowercase())
            }
        };

        match policy.mode {
            TrafficFilterMode::BlockBlacklisted => {
                for entry in &policy.blocked_hosts {
                    let trimmed = entry.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    plan.browser_url_blocklist.push(trimmed.to_string());
                    // NRPT operates on DNS domain suffixes (only entries without URL paths)
                    let no_scheme = strip_scheme(trimmed);
                    if !no_scheme.contains('/') {
                        if let Some(domain) = extract_domain(trimmed) {
                            let suffix = if domain.starts_with('.') {
                                domain
                            } else {
                                format!(".{domain}")
                            };
                            if !plan.nrpt_blocked_suffixes.contains(&suffix) {
                                plan.nrpt_blocked_suffixes.push(suffix);
                            }
                        }
                    }
                }
            }
            TrafficFilterMode::BlockAllExceptWhitelist => {
                plan.browser_url_blocklist.push(String::from("*"));
                for entry in &policy.allowed_hosts {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() {
                        plan.browser_url_allowlist.push(trimmed.to_string());
                    }
                }
            }
            TrafficFilterMode::AllowAll => {}
        }

        plan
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

    /// Converts all currently compiled rules into validated Win32 WFP filter specifications
    /// and installs them into an active dynamic WFP session (`FwpmEngineOpen0`).
    pub fn install_live_wfp_rules(&self) -> Result<(WfpSessionHandle, Vec<u64>), OuwfError> {
        let rules = super::lock_unpoisoned(&self.rules).clone();
        let session = WfpSessionHandle::open_dynamic(DEFAULT_WFP_SESSION_NAME)?;
        let mut ids = Vec::with_capacity(rules.len());
        for rule in &rules {
            let (layer_v6, v4_cidr, v6_cidr) = match rule.remote_ip {
                Some(IpAddr::V4(ip)) => {
                    let prefix = u32::from(rule.remote_subnet_mask.unwrap_or(32).min(32));
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    (false, Some((u32::from(ip), mask)), None)
                }
                Some(IpAddr::V6(ip)) => (
                    true,
                    None,
                    Some((ip.octets(), rule.remote_subnet_mask.unwrap_or(128).min(128))),
                ),
                None => (false, None, None),
            };
            let proto = match rule.protocol {
                TransportProtocol::Tcp => Some(6),
                TransportProtocol::Udp => Some(17),
                TransportProtocol::All => None,
            };
            let spec = WfpFilterSpec {
                name: rule.name.clone(),
                layer_v6,
                action: match rule.action {
                    FilterAction::Block => WfpFilterAction::Block,
                    FilterAction::Permit => WfpFilterAction::Permit,
                },
                remote_ipv4_cidr: v4_cidr,
                remote_ipv6_cidr: v6_cidr,
                protocol: proto,
                weight: u8::try_from(rule.weight.min(15))
                    .unwrap_or(openuwf_win32::DEFAULT_WFP_FILTER_WEIGHT),
            };
            ids.push(session.add_filter(&spec)?);
        }
        Ok((session, ids))
    }
}

impl NetworkContainmentEngine for WfpNetworkContainmentEngine {
    fn apply_policy(&mut self, policy: &NetworkPolicy) -> Result<(), LockdownError> {
        let compiled = self.compile_rules(policy)?;
        let host_plan = Self::compile_host_policies(policy);

        // Apply rules and host containment plan in memory
        let mut rules_guard = super::lock_checked(&self.rules, "NetworkContainment")?;
        *rules_guard = compiled;
        *super::lock_checked(&self.host_plan, "NetworkContainment")? = host_plan;

        let mut status = super::lock_checked(&self.state, "NetworkContainment")?;
        status.is_active = policy.mode != TrafficFilterMode::AllowAll;
        status.session_id = 0x5746_505F_5345_5331; // "WFP_SES1"
        status.sublayer_weight = policy.wfp_sublayer_weight;
        status.installed_rules_count = rules_guard.len();
        status.active_mode = policy.mode;

        Ok(())
    }

    fn clear_policy(&mut self) -> Result<(), LockdownError> {
        super::lock_checked(&self.rules, "NetworkContainment")?.clear();
        *super::lock_checked(&self.host_plan, "NetworkContainment")? =
            HostContainmentPlan::default();

        let mut status = super::lock_checked(&self.state, "NetworkContainment")?;
        status.is_active = false;
        status.session_id = 0;
        status.installed_rules_count = 0;
        status.active_mode = TrafficFilterMode::AllowAll;

        Ok(())
    }
}
