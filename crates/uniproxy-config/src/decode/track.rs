//! Names that other servers refer to: route names (`name`) and `track`, with the checks of
//! `track` across the whole configuration.

use std::collections::HashSet;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::Node;

use super::util::{text, valid_ident};

pub(super) const NAME_HINT: &str = "допустимы буквы, цифры, _, - и . до 64 символов";

/// A name of a route or a server.
pub(super) fn name_token(d: &mut Diags, node: &Node, what: &str) -> Option<String> {
    let v = text(d, node)?;
    if !valid_ident(v) {
        d.err(node.pos, format!("неверное имя {what}: \"{v}\""), Some(NAME_HINT.into()));
        return None;
    }
    Some(v.to_string())
}

/// `track: [<маршрут>/]<имя сервера>`.
pub(super) fn track_of(d: &mut Diags, node: &Node) -> Option<Track> {
    let v = text(d, node)?;
    let (route, server) = match v.split_once('/') {
        Some((route, server)) => (Some(route), server),
        None => (None, v),
    };
    if !route.is_none_or(valid_ident) || !valid_ident(server) {
        d.err(node.pos, format!("track: нужно [маршрут/]имя сервера, а не \"{v}\""), Some(NAME_HINT.into()));
        return None;
    }
    Some(Track { route: route.map(str::to_string), server: server.to_string(), line: node.pos.line, col: node.pos.col })
}

/// Servers of a route, or of a TCP listener.
struct Slot<'a> {
    /// What a `track` calls them: the name of the route, or of the listener.
    name: Option<&'a str>,
    /// The number of the listener; `None`: a route of a site.
    listener: Option<usize>,
    /// `None`: it does not proxy to servers.
    servers: Option<(&'a [Backend], &'a HealthCheck)>,
}

/// Checks `track` across the configuration, at each tracking server: the target route and server
/// exist, the target is not the server itself, it has a check at the end of its chain, and no
/// chain comes back to the server.
pub(super) fn check_tracks(d: &mut Diags, sites: &[Site], tcp: &[(TcpListener, Pos)]) {
    let routes = || sites.iter().flat_map(|s| s.routes.iter());
    let mut taken: HashSet<&str> = HashSet::new();
    for n in routes().filter_map(|r| r.name.as_ref()) {
        if !taken.insert(&n.name) {
            d.err(Pos { line: n.line, col: n.col }, format!("имя маршрута \"{}\" уже занято в конфиге", n.name), None);
        }
    }
    let mut slots: Vec<Slot> = routes()
        .map(|r| Slot {
            name: r.name.as_ref().map(|n| n.name.as_str()),
            listener: None,
            servers: r.action.proxy().map(|p| (p.backends.as_slice(), &p.health)),
        })
        .collect();
    for (i, (l, _)) in tcp.iter().enumerate() {
        let of = |name, pool| Slot { name, listener: Some(i), servers: Some(servers_of(pool)) };
        slots.push(of(l.name.as_deref(), &l.pool));
        slots.extend(l.routes.iter().filter(|r| r.use_route.is_none()).map(|r| of(r.name.as_deref(), &r.pool)));
    }
    let names = Names { slots: &slots };

    for (i, s) in slots.iter().enumerate() {
        let Some((servers, _)) = s.servers else { continue };
        for (bi, b) in servers.iter().enumerate() {
            let Some(t) = &b.track else { continue };
            let at = Pos { line: t.line, col: t.col };
            let from = match names.resolve(t, i) {
                Ok(from) => from,
                Err(why) => {
                    d.err(at, why, None);
                    continue;
                }
            };
            if from == (i, bi) {
                d.err(at, "track: сервер не может следить за самим собой", None);
                continue;
            }
            if let Err(why) = names.chain_ends_in_check(from, (i, bi)) {
                d.err(at, why.0, why.1);
            }
        }
    }
}

fn servers_of(pool: &TcpPool) -> (&[Backend], &HealthCheck) {
    (&pool.backends, &pool.health)
}

/// Where `track` looks for its targets.
struct Names<'a, 'b> {
    slots: &'b [Slot<'a>],
}

impl Names<'_, '_> {
    /// The server a `track` names: `(slot, backend index)`, or the message for why not.
    fn resolve(&self, t: &Track, here: usize) -> Result<(usize, usize), String> {
        let slot = match &t.route {
            None => here,
            // Several listeners may have routes of one name: its own comes first, and then the sites.
            Some(r) => {
                let called = |mine: bool| self.slots.iter().position(|s| s.name == Some(r) && (!mine || s.listener == self.slots[here].listener));
                called(true).or_else(|| called(false)).ok_or_else(|| format!("track: маршрута \"{r}\" нет в конфиге"))?
            }
        };
        let Some((servers, _)) = self.slots[slot].servers else {
            return Err(format!("track: маршрут \"{}\" не проксирует на серверы", t.route.as_deref().unwrap_or("")));
        };
        let Some(bi) = servers.iter().position(|b| b.name.as_deref() == Some(t.server.as_str())) else {
            return Err(format!("track: в маршруте нет сервера с name \"{}\"", t.server));
        };
        if servers[bi].replicas != Replicas::One {
            return Err(format!("track: сервер \"{}\" стоит за несколькими адресами (replicas): следить можно только за одним", t.server));
        }
        Ok((slot, bi))
    }

    /// Follows the chain from `from` (the tracked server) and checks that it ends at a server with a
    /// check, and never comes back to `me`. A loop that does not include `me` is reported at its own
    /// trackers, so the walk just stops there.
    fn chain_ends_in_check(&self, from: (usize, usize), me: (usize, usize)) -> Result<(), (String, Option<String>)> {
        let mut seen = vec![me];
        let mut cur = from;
        loop {
            if cur == me {
                return Err(("track: цепочка track замыкается на этот сервер".into(), None));
            }
            if seen.contains(&cur) {
                return Ok(());
            }
            seen.push(cur);
            let (slot, bi) = cur;
            let Some(next) = self.slots[slot].servers.and_then(|(servers, _)| servers[bi].track.as_ref()) else { break };
            // An error in the next link is reported at that tracker.
            let Ok(n) = self.resolve(next, slot) else { return Ok(()) };
            cur = n;
        }
        let last = &self.slots[cur.0];
        if last.servers.is_some_and(|(_, health)| health.enabled || health.agent.is_some()) {
            return Ok(());
        }
        let name = last.name.unwrap_or("без имени");
        Err((
            format!("track: у конечного сервера цепочки нет проверки здоровья (маршрут \"{name}\")"),
            Some("включите health в маршруте этого сервера, или следите за сервером с проверкой".into()),
        ))
    }
}
