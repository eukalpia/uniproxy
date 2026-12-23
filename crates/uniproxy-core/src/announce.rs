//! The PROXY protocol header a server gets first on a connection made for it (HAProxy
//! `send-proxy`). It names the client whose request opened the connection, so such a connection
//! may serve that client only: the pool and the shared HTTP/2 connections key on it.

use std::net::{Ipv6Addr, SocketAddr};

use uniproxy_addr::Addr;

use crate::proxy_protocol::{self, ProxyHeader};
use crate::tcp::SendProxy;

/// The addresses a header announces: those of the client connection, and its local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Client {
    pub src: Addr,
    pub dst: Addr,
}

/// What a connection to a server was opened with: the header version, and the client it is
/// for. `client: None` is a LOCAL header (health checks), which names no address. Nor does the
/// header for a client of a unix socket: it has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Announce {
    pub version: SendProxy,
    pub client: Option<Client>,
}

impl Announce {
    /// The announcement for a server with `version`; `None` when it sends no header.
    pub fn of(version: SendProxy, client: Option<Client>) -> Option<Announce> {
        (version != SendProxy::Off).then_some(Announce { version, client })
    }

    /// Appends the header bytes.
    pub fn encode(self, out: &mut Vec<u8>) {
        let addrs = self.client.and_then(|c| Some((c.src.inet()?, c.dst.inet()?)));
        let header = match addrs {
            Some((src, dst)) => ProxyHeader { src, dst },
            // Mixed families carry no address block: `PROXY UNKNOWN` in v1, LOCAL in v2.
            None => ProxyHeader {
                src: SocketAddr::from(([0, 0, 0, 0], 0)),
                dst: SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            },
        };
        match self.version {
            SendProxy::Off => {}
            SendProxy::V1 => proxy_protocol::encode_v1(&header, out),
            SendProxy::V2 => proxy_protocol::encode_v2(&header, out),
        }
    }
}
