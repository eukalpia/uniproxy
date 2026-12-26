//! A backend is one proxy in HAProxy, whoever sends requests to it: its servers have one limit, one check
//! and one line in the statistics. Here it is one route with the name of the backend, and the other
//! places name it (`use_route`).

use std::collections::{HashMap, HashSet};

use super::rules::rule_text;
use uniproxy_config::model::{Action, ByName, HeaderRules, Ident, Matcher, Route, Site};

/// A route that sends its requests to the one called `name`, or by the name that this format gives.
pub(super) fn reference(matcher: Matcher, name: &str, line: usize) -> Route {
    Route {
        name: None,
        by_name: ByName::No,
        matcher,
        action: Action::Use(rule_text(name, line)),
        headers: HeaderRules::default(),
        response_headers: HeaderRules::default(),
        http_request: Vec::new(),
        http_response: Vec::new(),
        http_after_response: Vec::new(),
        spoe: Vec::new(),
        forward_auth: Default::default(),
        tracing: None,
        max_body: None,
    }
}

/// What a route is, apart from when it is chosen. (The number and the guid of a backend are on the first
/// of its routes only.)
fn servers_of(r: &Route) -> Route {
    let mut r = Route { name: None, by_name: ByName::No, matcher: Matcher::default(), ..r.clone() };
    if let Some(p) = r.action.proxy_mut() {
        p.ident = Ident::default();
    }
    r
}

/// The first route of each backend keeps its name. The others name it, if they are the same: the
/// timeouts and the headers of another frontend make another route.
pub(super) fn backends(sites: &mut [Site]) {
    let hosts: Vec<String> = sites.iter().map(|s| s.host.clone()).collect();
    // A route without a name is called as its host, `<host>_2` and so on.
    let may_be = |name: &str| {
        let plain = name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        plain && !hosts.iter().any(|h| name.strip_prefix(h.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('_')))
    };
    let mut first: HashMap<String, (usize, usize)> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    for site in 0..sites.len() {
        let mut at = 0;
        while at < sites[site].routes.len() {
            let route = &sites[site].routes[at];
            let Some(name) = route.name.as_ref().map(|n| n.name.clone()) else {
                at += 1;
                continue;
            };
            let known = first.get(&name).copied();
            // The number and the guid of a backend are those of one route.
            let again = !seen.insert(name.clone());
            match known {
                None if may_be(&name) => _ = first.insert(name, (site, at)),
                None => sites[site].routes[at].name = None,
                Some((s, a)) if servers_of(&sites[s].routes[a]) == servers_of(route) => {
                    let line = route.matcher.cond.as_ref().map_or(0, |c| c.line);
                    let (by_name, matcher) = (route.by_name, route.matcher.clone());
                    if by_name == ByName::Only {
                        // It is there, and only needs to be known by its name.
                        if sites[s].routes[a].by_name == ByName::No {
                            sites[s].routes[a].by_name = ByName::Yes;
                        }
                        sites[site].routes.remove(at);
                        continue;
                    }
                    sites[site].routes[at] = reference(matcher, &name, line);
                }
                Some(_) => sites[site].routes[at].name = None,
            }
            if again && let Some(p) = sites[site].routes[at].action.proxy_mut() {
                p.ident = Ident::default();
            }
            at += 1;
        }
    }
}
