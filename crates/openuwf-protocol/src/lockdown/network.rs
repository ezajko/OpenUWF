//! Subdomain 1.1: Network Containment Policy Contracts (Zero Hardcoding)
//!
//! Author: Ernedin Zajko <ezajko@root.ba>

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Traffic filtering mode applied by the WFP engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TrafficFilterMode {
    #[default]
    AllowAll,
    BlockAllExceptWhitelist,
    BlockBlacklisted,
}

/// Port filter rule defining directional protocol and port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub protocol: TransportProtocol,
    pub port: u16,
    pub description: String,
}

/// Declarative network policy configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub mode: TrafficFilterMode,
    pub allowed_hosts: Vec<String>,
    pub allowed_subnets: Vec<String>,
    pub allowed_port_rules: Vec<PortRule>,
    #[serde(default)]
    pub blocked_hosts: Vec<String>,
    #[serde(default)]
    pub blocked_subnets: Vec<String>,
    #[serde(default)]
    pub blocked_port_rules: Vec<PortRule>,
    pub block_doh_dot: bool,
    pub isolate_lan: bool,
    pub block_vpn: bool,
    pub internal_dns_servers: Vec<String>,
    pub wfp_sublayer_weight: u16,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            mode: TrafficFilterMode::AllowAll,
            allowed_hosts: Vec::new(),
            allowed_subnets: Vec::new(),
            allowed_port_rules: vec![
                PortRule {
                    protocol: TransportProtocol::All,
                    port: 53,
                    description: String::from("DNS Query"),
                },
                PortRule {
                    protocol: TransportProtocol::Tcp,
                    port: 80,
                    description: String::from("HTTP Web"),
                },
                PortRule {
                    protocol: TransportProtocol::Tcp,
                    port: 443,
                    description: String::from("HTTPS Secure Web"),
                },
                PortRule {
                    protocol: TransportProtocol::Udp,
                    port: 123,
                    description: String::from("NTP Time Sync"),
                },
            ],
            blocked_hosts: Vec::new(),
            blocked_subnets: Vec::new(),
            blocked_port_rules: Vec::new(),
            block_doh_dot: true,
            isolate_lan: true,
            block_vpn: true,
            internal_dns_servers: Vec::new(),
            wfp_sublayer_weight: 0x8000,
        }
    }
}

impl NetworkPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode == TrafficFilterMode::BlockAllExceptWhitelist
            && self.allowed_hosts.is_empty()
            && self.allowed_subnets.is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "BlockAllExceptWhitelist requires at least one allowed host or subnet",
            ));
        }
        if self.mode == TrafficFilterMode::BlockBlacklisted
            && self.blocked_hosts.is_empty()
            && self.blocked_subnets.is_empty()
            && self.blocked_port_rules.is_empty()
        {
            return Err(ConfigError::InvalidValue(
                "BlockBlacklisted requires at least one blocked host, subnet, or port rule",
            ));
        }
        for subnet in self
            .allowed_subnets
            .iter()
            .chain(self.blocked_subnets.iter())
        {
            if subnet.is_empty() {
                return Err(ConfigError::InvalidValue("Subnet CIDR cannot be empty"));
            }
        }
        for host in self.allowed_hosts.iter().chain(self.blocked_hosts.iter()) {
            if host.is_empty() {
                return Err(ConfigError::InvalidValue("Host FQDN cannot be empty"));
            }
        }
        Ok(())
    }
}
