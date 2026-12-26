//! `vrrp`: addresses that several machines share (VRRP version 3, RFC 9568).

use std::net::IpAddr;
use std::time::Duration;

use super::peers::Net;

/// Addresses that move together: one of the machines has them at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpDef {
    pub name: String,
    /// The interface that gets the addresses, and on which the machines hear each other.
    pub interface: String,
    /// 1 to 255, the same on all machines. (`virtual_router_id` of keepalived.)
    pub id: u8,
    /// 1 to 255: who has the highest one has the addresses.
    pub priority: u8,
    /// All of one family; for IPv6 the link-local ones come first, as the protocol wants it.
    pub addresses: Vec<Net>,
    /// How often the machine with the addresses says so.
    pub every: Duration,
    /// Whether the addresses are taken from a machine with a lower priority.
    pub preempt: bool,
    /// For how long such a machine keeps them first.
    pub preempt_delay: Duration,
    /// The other machines, if they are to be spoken with one by one. Empty: all that are in the network.
    pub peers: Vec<IpAddr>,
    /// For how long there may be no worker that serves before the addresses are given up.
    pub down_after: Duration,
}

impl VrrpDef {
    pub fn is_v6(&self) -> bool {
        self.addresses.first().is_some_and(|a| a.addr.is_ipv6())
    }
}
