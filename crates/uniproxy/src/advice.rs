//! What a configuration says that has no effect. It is no error: the proxy serves. But somebody has meant
//! something by it, and mostly it is a protection that is not there.

use uniproxy_config::model::{Action, Backend, BackendTls, ByName, HealthCheck, PathMatch, Route};
use uniproxy_config::{Config, stats_guard};

/// One line for each such thing, for the log at the start and for `--check`.
pub(crate) fn of(config: &Config) -> Vec<String> {
    let mut found = Vec::new();
    for site in &config.sites {
        let (key, (front, front_acls)) = (site.key(), config.listen.rules_before(site));
        for (i, route) in site.routes.iter().enumerate() {
            let name = called(route, i);
            if let Some(p) = route.action.proxy()
                && unused_tls(&p.backend_tls, &p.backends, &p.health)
            {
                found.push(format!("сайт {}, {name}: backend_tls задан, но ни у одного сервера нет TLS: соединения идут открытым текстом. Нужно https:// в адресе или tls: true", key));
            }
            if let Action::Stats(page) = &route.action
                && !stats_guard::is_guarded(site, route, front, front_acls)
            {
                found.push(format!("сайт {}: страница статистики {} открыта всем (public: true): имена серверов и нагрузку видит любой, кто дойдёт до сайта. Поставьте вход или условие по адресу", key, page.uri));
            }
            if let Some(j) = site.routes[..i].iter().position(|before| takes_all_of(before, route)) {
                found.push(format!("сайт {}, {name}: запросы сюда не попадут, их раньше берёт {}: порядок маршрутов решает", key, called(&site.routes[j], j)));
            }
        }
    }
    for t in &config.tcp {
        for pool in std::iter::once(&t.pool).chain(t.routes.iter().map(|r| &r.pool)) {
            if unused_tls(&pool.backend_tls, &pool.backends, &pool.health) {
                found.push(format!("tcp {}: backend_tls задан, но ни у одного сервера нет TLS: соединения идут открытым текстом", t.listen));
            }
        }
    }
    for u in &config.udp {
        if u.base.listen.port() == Some(53) && u.responses.is_none() {
            found.push(format!("udp {}: для DNS задайте responses: 1. Без него сеанс каждого запроса живёт после ответа ещё timeout ({:?}), и под нагрузкой мест для новых не хватит", u.base.listen, u.timeout));
        }
    }
    found
}

fn called(route: &Route, index: usize) -> String {
    let path = match &route.matcher.path {
        PathMatch::Exact(p) => p.clone(),
        PathMatch::Prefix(p) => format!("{p}/*"),
    };
    match &route.name {
        Some(n) => format!("маршрут \"{}\" ({path})", n.name),
        None => format!("маршрут {} ({path})", index + 1),
    }
}

/// Settings of TLS for servers of which none speaks it, and whose checks do not either.
fn unused_tls(tls: &BackendTls, servers: &[Backend], health: &HealthCheck) -> bool {
    *tls != BackendTls::default() && !servers.is_empty() && servers.iter().all(|s| !s.tls && s.check.as_ref().is_none_or(|c| c.tls != Some(true))) && health.tls != Some(true)
}

/// Whether every request that `route` would take is taken by `before`, which stands in front of it.
fn takes_all_of(before: &Route, route: &Route) -> bool {
    let m = &before.matcher;
    let by_itself = |r: &Route| r.by_name != ByName::Only;
    let bare = m.methods.is_empty() && m.headers.is_empty() && m.query.is_empty() && m.cond.is_none();
    // One that is not published is passed over.
    let open = before.action.proxy().is_none_or(|p| !p.be_unpublished);
    // A statistics page takes only what begins with its own address.
    let any_path = !matches!(before.action, Action::Stats(_));
    bare && open && any_path && by_itself(before) && by_itself(route) && route.name.as_ref().is_none_or(|_| route.by_name == ByName::No) && covers(&m.path, &route.matcher.path)
}

fn covers(before: &PathMatch, path: &PathMatch) -> bool {
    match (before, path) {
        (PathMatch::Exact(a), PathMatch::Exact(b)) => a == b,
        (PathMatch::Exact(_), PathMatch::Prefix(_)) => false,
        (PathMatch::Prefix(a), PathMatch::Exact(b) | PathMatch::Prefix(b)) => b.strip_prefix(a.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advice(yaml: &str) -> Vec<String> {
        of(&uniproxy_config::from_yaml(yaml, "t.yaml").unwrap())
    }

    #[test]
    fn a_route_behind_one_that_takes_all_is_told_of() {
        let site = |routes: &str| format!("sites:\n  a.test:\n    tls: off\n    routes:\n{routes}");
        let all = "      - { to: 127.0.0.1:1 }\n";
        let admin = "      - { path: /admin/*, to: 127.0.0.1:2 }\n";
        let found = advice(&site(&format!("{all}{admin}")));
        assert!(found.len() == 1 && found[0].contains("/admin/*") && found[0].contains("маршрут 1"), "{found:?}");
        assert_eq!(advice(&site(&format!("{admin}{all}"))), [""; 0]);
        for (before, after, told) in [
            ("path: /a/*", "path: /a/b", true),
            ("path: /a/*", "path: /a", true),
            ("path: /a/*", "path: /ab", false),
            ("path: /a", "path: /a/*", false),
            ("path: /a/*, methods: [GET]", "path: /a/b", false),
            ("path: /a/*, if: \"{ src 10.0.0.0/8 }\"", "path: /a/b", false),
            ("path: /a/*, be_unpublished: true", "path: /a/b", false),
            ("path: /a/*, name: x, by_name: only", "path: /a/b", false),
            // Others name this one.
            ("path: /a/*", "path: /a/b, name: x, by_name: true", false),
        ] {
            let found = advice(&site(&format!("      - {{ {before}, to: 127.0.0.1:1 }}\n      - {{ {after}, to: 127.0.0.1:2 }}\n")));
            assert_eq!(found.len(), usize::from(told), "{before} | {after}: {found:?}");
        }
    }

    #[test]
    fn a_page_of_statistics_for_everybody_is_told_of() {
        let site = |page: &str| advice(&format!("sites:\n  a.test:\n    tls: off\n    routes:\n      - {{ {page} }}\n      - {{ to: 127.0.0.1:1 }}\n"));
        let open = site("stats: { uri: /s, public: true }");
        // (And nothing is said of the route behind it: the page takes only its own address.)
        assert!(open.len() == 1 && open[0].contains("/s открыта всем"), "{open:?}");
        assert_eq!(site("stats: { uri: /s, public: true }, if: \"{ src 10.0.0.0/8 }\""), [""; 0]);
        assert_eq!(site("stats: { uri: /s }, http_request: [\"auth unless { http_auth(x) }\"]"), [""; 0]);
        let behind = "sites:\n  a.test:\n    tls: off\n    routes:\n      - { to: 127.0.0.1:1 }\n      - { if: \"{ src 10.0.0.0/8 }\", stats: { uri: /s } }\n";
        assert!(advice(behind)[0].contains("не попадут"));
    }

    #[test]
    fn dns_that_keeps_its_sessions_is_told_of() {
        let with = |port: u16, more: &str| advice(&format!("udp:\n  - {{ listen: \":{port}\", to: \"10.0.0.1:53\"{more} }}\n")).len();
        assert_eq!([with(53, ""), with(53, ", responses: 1"), with(514, "")], [1, 0, 0]);
    }

    #[test]
    fn settings_of_tls_that_nobody_uses_are_told_of() {
        let with = |to: &str, more: &str| advice(&format!("sites:\n  a.test:\n    tls: off\n    to: \"{to}\"\n    backend_tls: {{ sni: api.internal }}\n{more}"));
        assert_eq!(with("10.0.0.4:443", "").len(), 1);
        assert_eq!(with("https://10.0.0.4:443", ""), [""; 0]);
        assert_eq!(with("10.0.0.4:443", "    health: { tls: true }\n"), [""; 0]);
        let tcp = |to: &str| advice(&format!("tcp:\n  - listen: \":5000\"\n    to: [{to}]\n    backend_tls: {{ sni: db.internal }}\n"));
        assert_eq!((tcp("\"10.0.0.4:5432\"").len(), tcp("{ addr: \"10.0.0.4:5432\", tls: true }").len()), (1, 0));
    }
}
