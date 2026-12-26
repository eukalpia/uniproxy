//! Resolvers configuration: defaults follow configuration.txt section 5.3.2.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::wire::{TYPE_A, TYPE_AAAA};

/// Address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// IPv4 (`resolve-prefer ipv4`).
    Ipv4,
    /// IPv6 (`resolve-prefer ipv6`). The HAProxy default.
    Ipv6,
}

/// A CIDR network, used by `resolve-net`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    /// `None` if the prefix is longer than the address.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Network> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Network { addr, prefix })
    }

    /// Parses `addr/prefix`. A bare address is a host route.
    pub fn parse(s: &str) -> Result<Network, ConfigError> {
        let bad = || ConfigError::BadNetwork(s.to_string());
        let (addr_text, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (s, None),
        };
        let addr: IpAddr = addr_text.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        Network::new(addr, prefix.unwrap_or(max)).ok_or_else(bad)
    }

    /// True when `ip` is in this network. Different families never match.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(x)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(net) & mask == u32::from(x) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(x)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(net) & mask == u128::from(x) & mask
            }
            _ => false,
        }
    }
}

/// Hold periods per status (configuration.txt, `hold`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hold {
    /// Cached valid answers when no requester is attached. Unused here: every resolution has a requester.
    pub valid: Duration,
    /// Age after which an answer record that was not refreshed is removed.
    pub obsolete: Duration,
    /// Keep the last good answer after NXDOMAIN for this long.
    pub nx: Duration,
    /// After any other error.
    pub other: Duration,
    /// After REFUSED.
    pub refused: Duration,
    /// After a timeout.
    pub timeout: Duration,
}

impl Default for Hold {
    fn default() -> Hold {
        Hold {
            valid: Duration::from_secs(10),
            obsolete: Duration::ZERO,
            nx: Duration::from_secs(30),
            other: Duration::from_secs(30),
            refused: Duration::from_secs(30),
            timeout: Duration::from_secs(30),
        }
    }
}

/// One `nameserver` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nameserver {
    /// Unique name inside the resolvers section.
    pub name: String,
    /// Transport address. Port 53 when none was given.
    pub addr: SocketAddr,
}

/// A `resolvers` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Nameservers, queried together on every attempt.
    pub nameservers: Vec<Nameserver>,
    /// `accepted_payload_size`, 512 to 65535. Default 512.
    pub accepted_payload_size: u32,
    /// `resolve_retries`. Queries per resolution. Default 3.
    pub resolve_retries: u32,
    /// `timeout resolve`. Period between resolutions. Default 1s.
    pub timeout_resolve: Duration,
    /// `timeout retry`. Wait before resending a query. Default 1s.
    pub timeout_retry: Duration,
    /// `hold` periods.
    pub hold: Hold,
    /// `dns-accept-family`
    pub accept: Accept,
}

/// The families that are asked for, and whose addresses count (`dns-accept-family`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Accept {
    /// A and AAAA records.
    #[default]
    Both,
    /// A records only.
    Ipv4,
    /// AAAA records only.
    Ipv6,
}

impl Accept {
    /// Whether `ip` is of a family that counts.
    pub fn takes(self, ip: &IpAddr) -> bool {
        match self {
            Accept::Both => true,
            Accept::Ipv4 => ip.is_ipv4(),
            Accept::Ipv6 => ip.is_ipv6(),
        }
    }

    /// The family that is asked for first, for a name that prefers `family`.
    pub(crate) fn first(self, family: Family) -> u16 {
        match (self, family) {
            (Accept::Ipv4, _) | (Accept::Both, Family::Ipv4) => TYPE_A,
            (Accept::Ipv6, _) | (Accept::Both, Family::Ipv6) => TYPE_AAAA,
        }
    }
}

impl Default for Config {
    fn default() -> Config {
        Config {
            nameservers: Vec::new(),
            accepted_payload_size: 512,
            resolve_retries: 3,
            timeout_resolve: Duration::from_secs(1),
            timeout_retry: Duration::from_secs(1),
            hold: Hold::default(),
            accept: Accept::Both,
        }
    }
}

/// Options for a name resolved to addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrvOptions {
    /// `resolve-prefer`.
    pub family_prefer: Family,
    /// `resolve-net`, in order of preference.
    pub net_prefer: Vec<Network>,
    /// `resolve-opts ignore-weight`.
    pub ignore_weight: bool,
    /// `resolve-opts allow-dup-ip`. Default `false` (`prevent-dup-ip`).
    pub allow_dup_ip: bool,
}

/// Errors from configuration parsing and validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `accepted_payload_size` is outside 512..=65535.
    PayloadSize(u32),
    /// `resolve_retries` is zero.
    NoRetries,
    /// A malformed address.
    BadAddress(String),
    /// A malformed network.
    BadNetwork(String),
    /// Duplicate nameserver name.
    DuplicateNameserver(String),
}

/// Parses a nameserver address: `10.0.0.1`, `10.0.0.1:53`, `::1`, `[::1]:53`.
pub fn parse_nameserver_addr(s: &str) -> Result<SocketAddr, ConfigError> {
    let bad = || ConfigError::BadAddress(s.to_string());
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(bad())
}
