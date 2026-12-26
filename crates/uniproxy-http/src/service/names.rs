//! What frontends, backends and servers are called: in the statistics, the log and the rules.

use std::collections::{HashMap, HashSet};

use uniproxy_acl::names::Names;
use uniproxy_config::Config;
use uniproxy_config::model::{LogFormat, LogProfile, PathMatch, ProfileLine, RuleText};
use uniproxy_route::Router;

use crate::service::RouteRt;

/// The name of each route: its own, or that of its site (the host, or `<host>@<address>`), with `_2`,
/// `_3` and so on from the second route of the site on.
pub(super) fn of_routes(router: &Router) -> Result<Vec<String>, String> {
    let mut of_site = HashMap::<usize, usize>::new();
    let mut names = Vec::new();
    for id in router.route_ids() {
        let site = router.site_of(id);
        let host = router.site_config(site).key();
        let n = of_site.entry(site.index()).or_insert(0);
        names.push(match (&router.route_config(id).name, *n) {
            (Some(own), _) => own.name.clone(),
            (None, 0) => host.into_owned(),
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
                return Err(format!("сайт {}: путь маршрута \"{path}\" не встретится ни в одном запросе: такие получают 400", site.key()));
            }
        }
    }
    Ok(())
}

/// What the rules can name: in `nbsrv(<backend>)`, `srv_conn(<backend>/<server>)` and the like.
pub(super) fn of_rules(config: &Config, route_names: &[String], routes: &[RouteRt]) -> Names {
    let servers = |route: &RouteRt| route.proxy().map(|p| p.pool.servers().iter().map(|s| s.name().to_owned()).collect()).unwrap_or_default();
    Names {
        frontends: crate::frontend::names(config).map(str::to_owned).collect(),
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
    let fields = |f: &[(String, RuleText)]| f.iter().any(|(_, text)| asks(&text.text));
    let of_log = [&config.log.format, &config.log.tcp_format, &config.log.error_format].into_iter().any(format)
        || sd(&config.log.format_sd)
        || fields(&config.log.fields)
        || config
            .sites
            .iter()
            .filter_map(|s| s.log.as_ref())
            .chain(config.streams().filter_map(|t| t.log.as_ref()))
            .any(|l| l.format.as_ref().is_some_and(format) || l.error_format.as_ref().is_some_and(format) || sd(&l.format_sd) || fields(&l.fields));
    let line = |l: &ProfileLine| l.format.as_ref().is_some_and(format);
    let of_profiles = config.log_profiles.iter().any(|(_, p)| {
        let LogProfile { request, response, after_response, steps, tag: _ } = p;
        [request, response, after_response].into_iter().flatten().chain(steps.iter().map(|(_, l)| l)).any(line)
    });
    of_log
        || of_profiles
        || config.sites.iter().any(|s| {
            s.acls.iter().any(|a| asks(&a.body.text))
                || [&s.http_request, &s.http_response, &s.http_after_response].into_iter().any(|r| any(r))
                || s.routes.iter().any(|r| [&r.http_request, &r.http_response, &r.http_after_response].into_iter().any(|r| any(r)))
        })
}
