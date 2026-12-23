//! Where a check connects, and with which TLS and PROXY header (HAProxy `check.c`).
//!
//! A check to the server's own address inherits its transport and its PROXY header. A check with
//! its own `port` or `addr` inherits neither: it is plain and has no header, unless the
//! configuration says `tls` or `send_proxy` (`check-ssl`, `check-send-proxy`).

use std::net::SocketAddr;

use uniproxy_addr::Addr;

use super::CheckParams;
use crate::announce::Announce;
use crate::lb::Server;
use crate::tcp::SendProxy;
use crate::upstream::ServerTls;

/// Whether a check uses TLS: the configuration of the check decides; without a word there, a check
/// that goes to the server's own address uses TLS when the server does.
pub(super) fn wants_tls(said: Option<bool>, moved: bool, server_tls: bool) -> bool {
    said.unwrap_or(!moved && server_tls)
}

/// The PROXY header version of a check, or `None`. The same rule as [`wants_tls`]; a check that
/// sends a header to a server without one uses v1.
fn header_for(said: Option<bool>, moved: bool, server: SendProxy) -> Option<SendProxy> {
    if !said.unwrap_or(!moved && server != SendProxy::Off) {
        return None;
    }
    Some(if server == SendProxy::Off { SendProxy::V1 } else { server })
}

/// Where and how one check connects.
pub(super) struct Plan {
    /// The addresses to try, in order.
    pub addrs: Vec<Addr>,
    pub tls: Option<ServerTls>,
    pub announced: Option<Announce>,
}

/// The plan for a check `p` of `server`, whose address may be another one each time.
pub(super) fn plan(server: &Server, p: &CheckParams) -> Result<Plan, String> {
    let moved = p.is_moved();
    let current = server.addr();
    let addrs = if moved {
        let (Some(ip), Some(port)) = (p.addr.or(current.ip()), p.port.or(current.port())) else {
            return Err("the server is a unix socket: a check elsewhere needs both an address and a port".into());
        };
        vec![SocketAddr::new(ip, port).into()]
    } else {
        std::iter::once(current).chain(server.others(current)).collect()
    };
    let tls = if wants_tls(p.tls, moved, server.tls.is_some()) {
        let known = server.tls.as_ref().or(p.own_tls.as_ref());
        Some(known.cloned().ok_or("check over TLS: no TLS settings for this server")?)
    } else {
        None
    };
    let tls = match (tls, &p.sni) {
        (Some(t), Some(name)) => {
            let name = uniproxy_tls::ServerName::try_from(name.clone()).map_err(|_| format!("bad check sni {name}"))?;
            Some(ServerTls { config: t.config, name })
        }
        (t, _) => t,
    };
    let announced = header_for(p.send_proxy, moved, server.send_proxy()).and_then(|v| Announce::of(v, None));
    Ok(Plan { addrs, tls, announced })
}
