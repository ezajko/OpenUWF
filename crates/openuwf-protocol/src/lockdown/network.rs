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
        for subnet in &self.allowed_subnets {
            if subnet.is_empty() {
                return Err(ConfigError::InvalidValue("Subnet CIDR cannot be empty"));
            }
        }
        for host in &self.allowed_hosts {
            if host.is_empty() {
                return Err(ConfigError::InvalidValue("Host FQDN cannot be empty"));
            }
        }
        Ok(())
    }
}
