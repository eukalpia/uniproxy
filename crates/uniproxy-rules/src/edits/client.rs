//! What rules change about the connection of the client: its addresses, as everything after the rule
//! sees them, and the marks on its packets.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// An address that rules may have changed, in whole or in part (`set-src`, `set-src-port`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Moved {
    pub(crate) ip: Option<IpAddr>,
    pub(crate) port: Option<u16>,
}

impl Moved {
    pub fn is_moved(&self) -> bool {
        self.ip.is_some() || self.port.is_some()
    }

    /// What `was` has become. The part that no rule has set stays. A client without an address
    /// (one of a unix socket) had the port 0, and gets 0.0.0.0 if only a port is set.
    pub fn over(&self, was: Option<SocketAddr>) -> Option<SocketAddr> {
        if !self.is_moved() {
            return was;
        }
        let ip = self.ip.or(was.map(|a| a.ip())).unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let port = self.port.or(was.map(|a| a.port())).unwrap_or(0);
        Some(SocketAddr::new(ip, port))
    }
}

/// The two ends of the client's connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    Src,
    Dst,
}

/// The changes to the connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientEdits {
    pub src: Moved,
    pub dst: Moved,
    /// `set-fc-mark`: for the firewall and for routing.
    pub mark: Option<u32>,
    /// `set-fc-tos`.
    pub tos: Option<u8>,
}

impl ClientEdits {
    pub(crate) fn end(&mut self, end: End) -> &mut Moved {
        match end {
            End::Src => &mut self.src,
            End::Dst => &mut self.dst,
        }
    }
}
