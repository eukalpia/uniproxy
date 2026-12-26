//! HAProxy `track` at start-up: each tracking server of a route is linked to the server it names,
//! in another route or the same one, once every route's pool exists.

use std::sync::Arc;

use uniproxy_config::model::Action;
use uniproxy_core::lb::{Pool, Server};
use uniproxy_route::Router;

use crate::service::RouteRt;

/// HAProxy `track`: each tracking server takes the state of the server it names, which is a server
/// of this service. Config has checked the names; a name that is not found here is a bug.
pub(super) fn link_tracks(router: &Router, routes: &[RouteRt], firsts: &[Option<Vec<usize>>]) -> Result<(), String> {
    let ids: Vec<_> = router.route_ids().collect();
    let by_name: std::collections::HashMap<&str, usize> = ids
        .iter()
        .enumerate()
        .filter_map(|(k, &id)| router.route_config(id).name.as_ref().map(|n| (n.name.as_str(), k)))
        .collect();
    for (k, &id) in ids.iter().enumerate() {
        let Action::Proxy(p) = &router.route_config(id).action else { continue };
        let RouteRt::Proxy(route) = &routes[k] else { continue };
        for (bi, b) in p.backends.iter().enumerate() {
            let Some(t) = &b.track else { continue };
            let target_route = match &t.route {
                Some(name) => *by_name.get(name.as_str()).ok_or_else(|| format!("track: маршрута \"{name}\" нет"))?,
                None => k,
            };
            let Action::Proxy(tp) = &router.route_config(ids[target_route]).action else {
                return Err("track: цель не проксирует на серверы".into());
            };
            let target_bi = tp
                .backends
                .iter()
                .position(|x| x.name.as_deref() == Some(t.server.as_str()))
                .ok_or_else(|| format!("track: нет сервера с name \"{}\"", t.server))?;
            let RouteRt::Proxy(target) = &routes[target_route] else { return Err("track: цель не прокси".into()) };
            let (Some(tf), Some(mine)) = (firsts[target_route].as_ref(), firsts[k].as_ref()) else {
                return Err("track: нет серверов".into());
            };
            let target_server = route_server(&target.pool, tf[target_bi])?;
            // A backend with `replicas` is several servers, up to the first one of the next backend.
            let servers = route.pool.servers();
            let end = mine.get(bi + 1).copied().unwrap_or(servers.len());
            for tracker in servers.get(mine[bi]..end).unwrap_or_default() {
                tracker.track(&target_server);
            }
        }
    }
    Ok(())
}

fn route_server(pool: &Pool, index: usize) -> Result<Arc<Server>, String> {
    pool.servers().get(index).cloned().ok_or_else(|| "track: сервер не найден".to_string())
}
