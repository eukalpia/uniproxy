//! HAProxy `track` where a TCP listener has one of the two servers: they are linked once the sites and all
//! listeners have theirs.

use std::sync::Arc;

use uniproxy_config::model::Track;
use uniproxy_core::lb::{Pool, Server};
use uniproxy_http::HttpService;

use crate::tcp_listeners::Tcp;

/// A server of a listener that tracks another one, and the pool that it is of.
pub(crate) struct Tracker {
    pub(crate) server: Arc<Server>,
    pub(crate) track: Track,
    pub(crate) pool: Arc<Pool>,
}

/// Gives each of them its target. The configuration has been checked: there is one.
pub(crate) fn link(http: Option<&HttpService>, tcp: &[Tcp]) -> Result<(), String> {
    let missing = |t: &Track| format!("track: нет сервера \"{}\"", t.server);
    let of_site = |route: &str, server: &str| http.and_then(|h| h.server_called(route, server));
    let of_any = |pool: &str, server: &str| tcp.iter().find_map(|l| of_listener(l, pool, server));
    for (server, track) in http.map_or(&[][..], HttpService::outside_tracks) {
        let target = track.route.as_deref().and_then(|pool| of_any(pool, &track.server));
        server.track(&target.ok_or_else(|| missing(track))?);
    }
    for l in tcp {
        for Tracker { server, track, pool } in &l.trackers {
            let target = match track.route.as_deref() {
                None => called(pool, &track.server),
                // In the order in which the configuration looks.
                Some(p) => of_listener(l, p, &track.server).or_else(|| of_site(p, &track.server)).or_else(|| of_any(p, &track.server)),
            };
            server.track(&target.ok_or_else(|| missing(track))?);
        }
    }
    Ok(())
}

fn of_listener(l: &Tcp, pool: &str, server: &str) -> Option<Arc<Server>> {
    let own = l.name.as_deref().filter(|n| *n == pool).map(|_| &l.pool);
    called(own.or_else(|| l.routes.iter().find(|r| r.name == pool).map(|r| &r.pool))?, server)
}

fn called(pool: &Pool, server: &str) -> Option<Arc<Server>> {
    pool.servers().iter().find(|s| s.name() == server).cloned()
}
