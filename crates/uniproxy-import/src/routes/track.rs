//! `track [<backend>/]<server>`: a server without checks of its own that is up while another one is.

use std::collections::HashSet;

use uniproxy_config::model::{Backend, Site, TcpListener, Track};

use crate::interp::{Ctx, Proxy, Server};

/// The servers whose state others take, as (backend, server): they need their names in the output.
pub(super) type Tracked = HashSet<(String, String)>;

pub(super) fn tracked(proxies: &[Proxy]) -> Tracked {
    let of = |p: &Proxy| p.name.clone().unwrap_or_default();
    let servers = proxies.iter().flat_map(|p| p.servers.iter().map(move |s| (p, s)));
    servers.filter_map(|(p, s)| s.params.track.clone().map(|(back, name)| (back.unwrap_or_else(|| of(p)), name))).collect()
}

/// Gives `out`, the servers of a route, what is said of tracking at `servers`, one for each.
pub(super) fn of_route(back: &Proxy, servers: &[&Server], out: &mut [Backend], cx: &mut Ctx<'_>) -> Option<()> {
    let mine = back.name.as_deref().unwrap_or_default();
    for (s, b) in servers.iter().zip(out) {
        if cx.tracked.contains(&(mine.to_string(), s.name.clone())) {
            b.name = Some(s.name.clone());
        }
        let Some((of, server)) = &s.params.track else { continue };
        if s.params.check == Some(true) || s.params.more.agent_check {
            cx.diags.error(s.line, format!("track у сервера \"{}\" вместе с check или agent-check: состояние берётся или от своей проверки, или от чужой", s.name));
            return None;
        }
        b.track = Some(Track { route: of.clone().filter(|of| of != mine), server: server.clone(), line: s.line, col: 0 });
    }
    Some(())
}

/// A server of another backend can be tracked if that backend is a route of its own name, or has a listener.
pub(super) fn check(sites: &[Site], tcp: &[TcpListener], cx: &mut Ctx<'_>) {
    let routes = || sites.iter().flat_map(|s| &s.routes);
    let of_sites = routes().filter(|r| r.action.proxy().is_some()).filter_map(|r| r.name.as_ref()).map(|n| n.name.as_str());
    let of_tcp = tcp.iter().flat_map(|l| l.name.iter().chain(l.routes.iter().filter_map(|r| r.name.as_ref()))).map(String::as_str);
    let known: HashSet<&str> = of_sites.chain(of_tcp).collect();
    let servers = routes().filter_map(|r| r.action.proxy()).flat_map(|p| &p.backends).chain(tcp.iter().flat_map(|l| l.pools()).flat_map(|p| &p.backends));
    for t in servers.filter_map(|b| b.track.as_ref()) {
        if let Some(of) = t.route.as_deref().filter(|of| !known.contains(of)) {
            cx.diags.error(t.line, format!("track {of}/{}: бэкенд \"{of}\" не получает запросов ни от одного сайта или слушателя, у него нет маршрута с этим именем", t.server));
        }
    }
}
