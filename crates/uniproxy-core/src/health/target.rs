//! Where a check connects, and with which TLS and PROXY header (HAProxy `check.c`).
//!
//! A check to the server's own address inherits its transport and its PROXY header. A check with
//! its own `port` or `addr` inherits neither: it is plain and has no header, unless the
//! configuration says `tls` or `send_proxy` (`check-ssl`, `check-send-proxy`).

use std::net::{IpAddr, SocketAddr};

use crate::announce::Announce;
use crate::lb::Server;
use crate::tcp::SendProxy;
use crate::upstream::ServerTls;

/// What one server's check needs on top of the route's settings.
#[derive(Debug, Clone, Default)]
pub struct CheckTarget {
    /// `to[].check.port`: the check port of this server.
    pub port: Option<u16>,
    /// `to[].check.addr`: the check address of this server.
    pub addr: Option<IpAddr>,
    /// TLS settings for the check when the server has none of its own: the route's `backend_tls`
    /// with the server's name. Set when [`wants_tls`] says so for this server.
    pub tls: Option<ServerTls>,
}

/// Whether a check uses TLS: the route's `tls` decides; without it, a check that goes to the
/// server's own address uses TLS when the server does.
pub fn wants_tls(route: Option<bool>, moved: bool, server_tls: bool) -> bool {
    route.unwrap_or(!moved && server_tls)
}

/// The PROXY header version of a check, or `None`. The same rule as [`wants_tls`]; a check that
/// sends a header on a server without one uses v1.
pub fn header_for(route: Option<bool>, moved: bool, server: SendProxy) -> Option<SendProxy> {
    if !route.unwrap_or(!moved && server != SendProxy::Off) {
        return None;
    }
    Some(if server == SendProxy::Off { SendProxy::V1 } else { server })
}

/// Where and how one check connects.
pub struct Plan {
    /// The addresses to try, in order.
    pub addrs: Vec<SocketAddr>,
    pub tls: Option<ServerTls>,
    pub announced: Option<Announce>,
}

/// The plan for a check of `server`. `port`, `addr`, `tls` and `send_proxy` are the route's
/// settings; the server's own `check` overrides the route's port and address.
pub fn plan(
    server: &Server,
    route: &super::CheckParams,
    target: &CheckTarget,
) -> Result<Plan, String> {
    let port = target.port.or(route.port);
    let addr = target.addr.or(route.addr);
    let moved = port.is_some() || addr.is_some();
    let current = server.addr();
    let addrs = if moved {
        vec![SocketAddr::new(addr.unwrap_or(current.ip()), port.unwrap_or(current.port()))]
    } else {
        std::iter::once(current).chain(server.others(current)).collect()
    };
    let tls = if wants_tls(route.tls, moved, server.tls.is_some()) {
        match (&server.tls, &target.tls) {
            (Some(own), _) => Some(own.clone()),
            (None, Some(alt)) => Some(alt.clone()),
            (None, None) => return Err("check over TLS: no TLS settings for this server".into()),
        }
    } else {
        None
    };
    let tls = match (tls, &route.sni) {
        (Some(t), Some(name)) => {
            let name = uniproxy_tls::ServerName::try_from(name.clone()).map_err(|_| format!("bad check_sni {name}"))?;
            Some(ServerTls { config: t.config, name })
        }
        (t, _) => t,
    };
    let announced = header_for(route.send_proxy, moved, server.send_proxy()).and_then(|v| Announce::of(v, None));
    Ok(Plan { addrs, tls, announced })
}
