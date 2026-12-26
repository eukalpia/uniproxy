//! `dns`: who is asked for the addresses of servers that are given by name.

use std::net::SocketAddr;
use std::time::Duration;

use super::net::IpNet;

/// `dns`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dns {
    /// For every name that is in none of the zones.
    pub main: Resolver,
    /// `zones`: a domain, and what is below it.
    pub zones: Vec<(String, Resolver)>,
    /// `accept` (HAProxy `dns-accept-family`), for all names that the process looks up.
    pub accept: AcceptFamily,
}

/// Which addresses of names are used at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AcceptFamily {
    #[default]
    Both,
    Ipv4,
    Ipv6,
    /// Those of IPv6 only as long as the system has a way to them.
    Auto,
}

/// Who is asked, how often, and what to do without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    /// `servers`. `None`: the system is asked, as other programs do (`/etc/hosts`, search domains).
    pub servers: Option<Vec<SocketAddr>>,
    /// How often a name is looked up.
    pub every: Duration,
    /// How long an answer is waited for before the next attempt.
    pub timeout: Duration,
    /// Attempts of one lookup.
    pub attempts: u32,
    /// Addresses of this family come first; the other one is asked for if there are none.
    pub prefer: IpFamily,
    /// Addresses in these networks come first.
    pub networks: Vec<IpNet>,
    /// The largest answer over UDP. What is larger comes over TCP.
    pub packet_size: u16,
    pub hold: DnsHold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// How long the last known addresses are used after an answer that has none. `None`: until there
/// is a better one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsHold {
    /// There is no such name (HAProxy `hold nx`).
    pub nx: Option<Duration>,
    pub refused: Option<Duration>,
    pub timeout: Option<Duration>,
    /// Any other failure.
    pub other: Option<Duration>,
    /// How long an address is used that is missing from the answer, for DNS servers that give
    /// only some of the addresses at a time.
    pub obsolete: Duration,
    /// How long a valid answer is used before the name is asked again (`do-resolve`).
    pub valid: Duration,
}

impl Default for Resolver {
    fn default() -> Resolver {
        Resolver {
            servers: None,
            every: Duration::from_secs(10),
            timeout: Duration::from_secs(1),
            attempts: 3,
            prefer: IpFamily::V4,
            networks: Vec::new(),
            packet_size: 1232,
            hold: DnsHold { valid: Duration::from_secs(10), ..DnsHold::default() },
        }
    }
}
