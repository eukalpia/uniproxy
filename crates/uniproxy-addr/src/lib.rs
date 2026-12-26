//! The address of a socket: an IP address with a port, or a unix socket of this machine.
#![forbid(unsafe_code)]

mod unix;

use std::fmt;
use std::net::{AddrParseError, IpAddr, SocketAddr};
use std::str::FromStr;

pub use unix::{BadUnixAddr, Kind, MOST, UnixAddr};

/// Where a connection comes from or goes to.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addr {
    Ip(SocketAddr),
    Unix(UnixAddr),
}

impl Addr {
    /// The IP address and the port; a unix socket has none.
    pub fn inet(self) -> Option<SocketAddr> {
        match self {
            Addr::Ip(a) => Some(a),
            Addr::Unix(_) => None,
        }
    }

    pub fn ip(self) -> Option<IpAddr> {
        self.inet().map(|a| a.ip())
    }

    pub fn port(self) -> Option<u16> {
        self.inet().map(|a| a.port())
    }

    pub fn unix(self) -> Option<UnixAddr> {
        match self {
            Addr::Ip(_) => None,
            Addr::Unix(a) => Some(a),
        }
    }

    /// Only this machine can reach it.
    pub fn is_local(self) -> bool {
        self.ip().is_none_or(|ip| ip.to_canonical().is_loopback())
    }
}

impl From<SocketAddr> for Addr {
    fn from(a: SocketAddr) -> Addr {
        Addr::Ip(a)
    }
}

impl From<UnixAddr> for Addr {
    fn from(a: UnixAddr) -> Addr {
        Addr::Unix(a)
    }
}

/// `10.0.0.1:80`, `[::1]:80`, `unix:/run/app.sock`, `abns:app`.
impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Addr::Ip(a) => a.fmt(f),
            Addr::Unix(a) => a.fmt(f),
        }
    }
}

impl fmt::Debug for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What [`Addr`] writes.
impl FromStr for Addr {
    type Err = BadAddr;
    fn from_str(s: &str) -> Result<Addr, BadAddr> {
        match UnixAddr::parse(s) {
            Some(unix) => unix.map(Addr::Unix).map_err(BadAddr::Unix),
            None => s.parse().map(Addr::Ip).map_err(BadAddr::Ip),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BadAddr {
    Ip(AddrParseError),
    Unix(BadUnixAddr),
}

impl fmt::Display for BadAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadAddr::Ip(e) => e.fmt(f),
            BadAddr::Unix(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for BadAddr {}
