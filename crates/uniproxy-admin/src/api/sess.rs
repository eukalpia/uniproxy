//! `show sess` and `shutdown session`: what the threads say of their connections, with the names
//! of the servers.

use std::collections::HashMap;

use uniproxy_addr::Addr;
use uniproxy_api::{Backend as _, QuicRequest, QuicRow, ServerRef, SessOf, SessQuery, SessionRow, SessionRows};
use uniproxy_core::lb::Pool;
use uniproxy_core::sessions::{self, QuicState, QuicView, View, Which};

use super::Api;

pub(super) async fn list(api: &Api<'_>, query: &SessQuery, most: usize) -> Result<SessionRows, String> {
    let which = which(api, query)?;
    Ok(collect(api, which, most).await)
}

/// The connections that `which` takes, the oldest `most` of them, with the names of their servers.
pub(super) async fn collect(api: &Api<'_>, which: Which, most: usize) -> SessionRows {
    let (found, count) = sessions::list(which, most).await;
    let mut servers = HashMap::new();
    for b in api.backends() {
        servers.extend(b.pool.servers().iter().map(|s| (s.number(), ServerRef { backend: b.name.clone(), server: s.name().to_string() })));
    }
    SessionRows { rows: found.into_iter().map(|v| row(v, &servers)).collect(), count }
}

fn which(api: &Api<'_>, query: &SessQuery) -> Result<Which, String> {
    let mut which = Which { id: query.id, older: query.older, ..Which::default() };
    match &query.of {
        None => {}
        Some(SessOf::Frontend(name)) => {
            if !api.admin.proxies.iter().flat_map(|p| &p.frontends).any(|gate| gate.name() == name) {
                return Err("No such frontend.".into());
            }
            which.frontend = Some(name.clone());
        }
        Some(SessOf::Backend(name)) => which.servers = Some(pool(api, name)?.servers().iter().map(|s| s.number()).collect()),
        Some(SessOf::Server(server)) => {
            let ServerRef { backend, server } = api.resolve(server);
            let pool = pool(api, &backend)?;
            let server = super::find(pool, &server).ok_or("No such server.")?;
            which.servers = Some(vec![server.number()]);
        }
    }
    Ok(which)
}

fn pool<'a>(api: &Api<'a>, backend: &str) -> Result<&'a Pool, String> {
    api.backends().find(|b| super::names(b, backend)).map(|b| &*b.pool).ok_or_else(|| "No such backend.".into())
}

fn row(v: View, servers: &HashMap<u64, ServerRef>) -> SessionRow {
    let proto = match v.client {
        Addr::Unix(_) => "unix_stream",
        Addr::Ip(a) if a.is_ipv4() => "tcpv4",
        Addr::Ip(_) => "tcpv6",
    };
    SessionRow {
        id: v.id,
        proto,
        client: v.client.to_string(),
        frontend: v.frontend,
        server: v.server.and_then(|n| servers.get(&n)).cloned(),
        age: v.age,
        requests: v.requests,
        quic: v.quic.map(quic_row),
    }
}

fn quic_row(q: QuicView) -> QuicRow {
    let QuicState { handshaking, closed, local, rtt, min_rtt, cwnd, mtu, sent_packets, lost_packets, lost_bytes, congestion_events } = q.state;
    QuicRow {
        state: if closed {
            "CLOSE"
        } else if handshaking {
            "HDSHK"
        } else {
            "ESTAB"
        },
        local: local.to_string(),
        rtt,
        min_rtt,
        cwnd,
        mtu,
        sent_packets,
        lost_packets,
        lost_bytes,
        congestion_events,
        glitches: q.glitches,
        requests: q.requests.into_iter().map(|r| QuicRequest { stream: r.stream, age: r.age }).collect(),
    }
}
