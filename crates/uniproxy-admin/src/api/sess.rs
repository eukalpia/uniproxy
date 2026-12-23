//! `show sess` and `shutdown session`: what the threads say of their connections, with the names
//! of the servers.

use std::collections::HashMap;

use uniproxy_addr::Addr;
use uniproxy_api::{ServerRef, SessOf, SessQuery, SessionRow, SessionRows};
use uniproxy_core::lb::Pool;
use uniproxy_core::sessions::{self, View, Which};

use super::Api;

pub(super) async fn list(api: &Api<'_>, query: &SessQuery, most: usize) -> Result<SessionRows, String> {
    let which = which(api, query)?;
    let (found, count) = sessions::list(which, most).await;
    let servers: HashMap<u64, ServerRef> = api
        .backends()
        .flat_map(|b| b.pool.servers().iter().map(|s| (s.number(), ServerRef { backend: b.name.clone(), server: s.name().to_string() })))
        .collect();
    Ok(SessionRows { rows: found.into_iter().map(|v| row(v, &servers)).collect(), count })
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
        Some(SessOf::Server(ServerRef { backend, server })) => {
            let pool = pool(api, backend)?;
            let server = super::position(pool, server).ok_or("No such server.")?;
            which.servers = Some(vec![pool.servers()[server].number()]);
        }
    }
    Ok(which)
}

fn pool<'a>(api: &Api<'a>, backend: &str) -> Result<&'a Pool, String> {
    api.backends().find(|b| b.name == backend).map(|b| &*b.pool).ok_or_else(|| "No such backend.".into())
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
    }
}
