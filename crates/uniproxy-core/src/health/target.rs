//! Where a check connects, and with which TLS and PROXY header (HAProxy `check.c`).
//!
//! A check to the server's own address inherits its transport and its PROXY header. A check with
//! its own `port` or `addr` inherits neither: it is plain and has no header, unless the
//! configuration says `tls` or `send_proxy` (`check-ssl`, `check-send-proxy`).

use std::net::SocketAddr;

use uniproxy_acl::cast::cast;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::sample::{Kind, Sample};
use uniproxy_addr::Addr;

use super::{CheckCtx, CheckParams, Vars};
use crate::announce::{Announce, Introduction};
use crate::lb::Server;
use crate::tcp::SendProxy;
use crate::upstream::ServerTls;
use crate::way::Way;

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
    pub way: Way,
}

/// How the checks of `server` reach it: as the traffic does, but `past` its SOCKS4 proxy if that is
/// said, and never with the first data in the first packet, since a check is to see whether the server
/// takes a connection.
pub(super) fn way_to(server: &Server, past: bool) -> Way {
    let mut way = server.way().map(|w| (**w).clone()).unwrap_or_default();
    way.socket.tfo = false;
    if past {
        way.socks4 = None;
    }
    way
}

/// The port that a check has of its own: what its expression gives, if that is a port, else its number.
fn port_of(server: &Server, p: &CheckParams, vars: &Vars) -> Option<u16> {
    let ctx = CheckCtx { vars, server: server.name() };
    let mut scratch = Scratch::default();
    let given = p.port_expr.as_ref().and_then(|e| cast(e.0.eval(&ctx, &mut scratch)?, Kind::Int));
    match given {
        Some(Sample::Int(n)) if n != 0 => u16::try_from(n).ok(),
        _ => None,
    }
    .or(p.port)
}

/// The plan for a check `p` of `server`, whose address may be another one each time.
pub(super) fn plan(server: &Server, p: &CheckParams, vars: &Vars) -> Result<Plan, String> {
    let moved = p.is_moved();
    let current = server.addr();
    // (Where the operator sends the checks now changes nothing of how they are made.)
    let (ip, port) = server.checks_elsewhere().of_check(p.addr, port_of(server, p, vars));
    let addrs = if ip.is_some() || port.is_some() {
        let (Some(ip), Some(port)) = (ip.or(current.ip()), port.or(current.port())) else {
            return Err("the server is a unix socket: a check elsewhere needs both an address and a port".into());
        };
        vec![SocketAddr::new(ip, port).into()]
    } else {
        std::iter::once(current).chain(server.others(current)).collect()
    };
    let tls = if wants_tls(p.tls, moved, server.tls.is_some()) {
        // A check over HTTP/2, or with an `alpn`, takes its own TLS, which offers that; any other must not
        // offer HTTP/2, also when the traffic does: the server would choose it.
        let known = match super::per_server::offers_its_own(p) {
            true => p.own_tls.clone(),
            false => server.tls.as_ref().or(p.own_tls.as_ref()).map(ServerTls::without_http2),
        };
        Some(known.ok_or("check over TLS: no TLS settings for this server")?)
    } else {
        None
    };
    let tls = match (tls, &p.sni) {
        (Some(t), Some(name)) => {
            let name = uniproxy_tls::ServerName::try_from(name.clone()).map_err(|_| format!("bad check sni {name}"))?;
            Some(ServerTls { name, ..t })
        }
        (t, _) => t,
    };
    let own = server.introduction();
    let announced = header_for(p.send_proxy, moved, own.version()).and_then(|v| match v == own.version() {
        true => own.announce(None, None),
        false => Introduction::from(v).announce(None, None),
    });
    Ok(Plan { addrs, tls, announced, way: way_to(server, p.socks4 == Some(false)) })
}
