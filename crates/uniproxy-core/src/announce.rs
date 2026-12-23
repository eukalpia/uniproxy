//! The PROXY protocol header a server gets first on a connection made for it (HAProxy
//! `send-proxy`). It names the client whose request opened the connection, so such a connection
//! may serve that client only: the pool and the shared HTTP/2 connections key on it.

use std::net::{Ipv6Addr, SocketAddr};

use crate::proxy_protocol::{self, ProxyHeader};
use crate::tcp::SendProxy;

/// The addresses a header announces: those of the client connection, and its local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Client {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// What a connection to a server was opened with: the header version, and the client it is
/// for. `client: None` is a LOCAL header (health checks), which names no address.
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
        let header = match self.client {
            Some(c) => ProxyHeader { src: c.src, dst: c.dst },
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
