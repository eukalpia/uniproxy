//! What frontends, backends and servers are called: in the statistics, the log and the rules.

use std::collections::{HashMap, HashSet};

use uniproxy_acl::names::Names;
use uniproxy_config::Config;
use uniproxy_config::model::{LogFormat, PathMatch, RuleText};
use uniproxy_route::Router;

use crate::service::RouteRt;

/// The frontend of the clients that speak plain HTTP, and that of those that speak TLS.
pub(super) const FRONTENDS: [&str; 2] = ["http", "https"];

/// The name of each route: its own, or that of its host, with `_2`, `_3` and so on from the second
/// route of the host on.
pub(super) fn of_routes(router: &Router) -> Result<Vec<String>, String> {
    let mut of_host = HashMap::<&str, usize>::new();
    let mut names = Vec::new();
    for id in router.route_ids() {
        let host = router.site_config(router.site_of(id)).host.as_str();
        let n = of_host.entry(host).or_insert(0);
        names.push(match (&router.route_config(id).name, *n) {
            (Some(own), _) => own.name.clone(),
            (None, 0) => host.to_owned(),
            (None, n) => format!("{host}_{}", n + 1),
        });
        *n += 1;
    }
    let mut seen = HashSet::new();
    match names.iter().find(|name| !seen.insert(name.as_str())) {
        Some(name) => Err(format!("two routes go by the name {name:?}: the first one without a `name` is called as its host")),
        None => Ok(names),
    }
}

/// A path that is refused in every request cannot be that of a route: nothing would ever go there.
pub(super) fn check_paths(config: &Config) -> Result<(), String> {
    for site in &config.sites {
        for route in &site.routes {
            let (PathMatch::Exact(path) | PathMatch::Prefix(path)) = &route.matcher.path;
            if uniproxy_route::plain_path(path.as_bytes()).is_none() {
                return Err(format!("сайт {}: путь маршрута \"{path}\" не встретится ни в одном запросе: такие получают 400", site.host));
            }
        }
    }
    Ok(())
}

/// What the rules can name: in `nbsrv(<backend>)`, `srv_conn(<backend>/<server>)` and the like.
pub(super) fn of_rules(route_names: &[String], routes: &[RouteRt]) -> Names {
    let servers = |route: &RouteRt| route.proxy().map(|p| p.pool.servers().iter().map(|s| s.name().to_owned()).collect()).unwrap_or_default();
    Names {
        frontends: FRONTENDS.iter().map(|&name| name.to_owned()).collect(),
        backends: route_names.iter().cloned().zip(routes.iter().map(servers)).collect(),
    }
}

/// Whether anything asks which rule was the last (`last_rule_file`, `last_rule_line`, `last_entity`),
/// or which one waited (`waiting_entity`): only then is that kept from one list of rules to the
/// next, and for the log.
pub(super) fn reads_last_rule(config: &Config) -> bool {
    let asks = |text: &str| ["last_rule_", "last_entity", "waiting_entity"].iter().any(|name| text.contains(name));
    let any = |rules: &[RuleText]| rules.iter().any(|r| asks(&r.text));
    let format = |f: &LogFormat| matches!(f, LogFormat::Haproxy(text) if asks(text));
    let sd = |t: &Option<String>| t.as_deref().is_some_and(asks);
    let of_log = [&config.log.format, &config.log.tcp_format, &config.log.error_format].into_iter().any(format)
        || sd(&config.log.format_sd)
        || config.sites.iter().filter_map(|s| s.log.as_ref()).any(|l| l.format.as_ref().is_some_and(format) || l.error_format.as_ref().is_some_and(format) || sd(&l.format_sd))
        || config.tcp.iter().filter_map(|t| t.log.as_ref()).any(|l| l.format.as_ref().is_some_and(format) || l.error_format.as_ref().is_some_and(format) || sd(&l.format_sd));
    of_log
        || config.sites.iter().any(|s| {
            s.acls.iter().any(|a| asks(&a.body.text))
                || [&s.http_request, &s.http_response, &s.http_after_response].into_iter().any(|r| any(r))
                || s.routes.iter().any(|r| [&r.http_request, &r.http_response, &r.http_after_response].into_iter().any(|r| any(r)))
        })
}
