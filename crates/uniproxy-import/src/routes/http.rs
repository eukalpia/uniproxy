//! HTTP-фронтенд: маршруты сайтов по хостам и бэкенд каждого маршрута.

use super::backend::{backend_list, hash_of, share_sockets, share_tls};
use super::persist::apply_http;
use super::default_target;
use super::headers::{backend_header_rules, frontend_header_rules, headers_from};
use super::health::health_of;
use super::host::{host_of, matcher_of};
use super::rules::{cache_use_order, check_front_native, header_order, route_dnf, rule_text, silent_dnf, verbatim_texts};
use super::listen::client_auth_of;
use super::site::{build_site, tls_of, SiteBase};
use super::share;
use super::stats_page;
use super::site_opts;
use super::timeouts::http_timeouts;
use super::validate::validate_site;
use crate::cond::Dnf;
use crate::extras::CacheDef;
use crate::interp::{Ctx, HttpAction, HttpRule, Mode, Proxy};
use crate::sections::Kind;
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{
    Action, Balance, ByName, HeaderRules, Matcher, Proxy as ProxyOut, Redirect, Route, RouteName, RuleText, Site,
};

/// Один вариант маршрутизации фронтенда до раскрытия по сайтам.
struct Alt {
    dnf: Dnf,
    action: AltAction,
    line: usize,
}

enum AltAction {
    Redirect { to: String, code: u16 },
    Use(String),
    /// The name of the backend comes out of this format.
    Named(String),
    /// The statistics page of the frontend.
    Stats(Box<Route>),
}

struct FrontRules {
    alts: Vec<Alt>,
    http_request: Vec<RuleText>,
    http_response: Vec<RuleText>,
}

/// Части маршрута, построенные из бэкенда.
struct Parts {
    proxy: ProxyOut,
    headers: HeaderRules,
    req: Vec<RuleText>,
    resp: Vec<RuleText>,
    after: Vec<RuleText>,
    spoe: Vec<RuleText>,
}

impl Parts {
    /// The route of the backend `name`. Whether it keeps its name is seen when all sites are there
    /// (`share::backends`).
    fn route(self, name: &str, matcher: Matcher) -> Route {
        Route {
            name: Some(RouteName { name: name.to_string(), line: 0, col: 0 }),
            by_name: ByName::No,
            matcher,
            action: Action::Proxy(self.proxy),
            headers: self.headers,
            response_headers: HeaderRules::default(),
            http_request: self.req,
            http_response: self.resp,
            http_after_response: self.after,
            spoe: self.spoe,
            forward_auth: Default::default(),
            tracing: None,
            max_body: None,
        }
    }
}

/// The routes of all backends that the formats of `alts` can name. They are never chosen by themselves.
fn nameable<'a>(p: &Proxy, alts: &[Alt], backends: &HashMap<&str, &'a Proxy>, front_headers: &[(String, Option<String>)], cx: &mut Ctx<'_>) -> Vec<(Route, &'a Proxy)> {
    let formats: Vec<(&str, &str)> = alts
        .iter()
        .filter_map(|a| match &a.action {
            AltAction::Named(f) => {
                let end = if f.contains(']') { f.rsplit(']').next().unwrap_or("") } else { "" };
                Some((f.split('%').next().unwrap_or(""), end))
            }
            _ => None,
        })
        .collect();
    if formats.is_empty() {
        return Vec::new();
    }
    let fits = |name: &str| formats.iter().any(|(begin, end)| name.len() >= begin.len() + end.len() && name.starts_with(begin) && name.ends_with(end));
    let mut all: Vec<(&str, &Proxy)> = backends.iter().map(|(n, b)| (*n, *b)).filter(|(n, b)| fits(n) && b.mode == Mode::Http && !b.servers.is_empty()).collect();
    all.sort_by_key(|(_, b)| b.line);
    let route = |(name, back): (&str, &'a Proxy)| {
        let parts = proxy_route(p, name, back.line, backends, front_headers, cx)?;
        Some((Route { by_name: ByName::Only, ..parts.route(name, matcher_of(&[], back.line)) }, back))
    };
    all.into_iter().filter_map(route).collect()
}

fn http_front_checks(p: &Proxy, cx: &mut Ctx<'_>) -> bool {
    if p.binds.is_empty() {
        cx.diags.warn(p.line, "фронтенд без bind: сайты не созданы");
        return false;
    }
    true
}

pub(super) fn http_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    caches: &HashMap<String, CacheDef>,
    lists: &HashSet<String>,
    pages: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<(Site, usize)> {
    if !http_front_checks(p, cx) {
        return Vec::new();
    }
    let tls = match tls_of(p, cx) {
        Some(t) => t,
        None => return Vec::new(),
    };

    let front_rules: Vec<&HttpRule> = p.http_rules.iter().filter(|r| r.frontend).collect();
    header_order(&front_rules, cx);
    let FrontRules { mut alts, http_request, http_response } = front_alternatives(p, &front_rules, cx);
    page_alternative(p, &mut alts, cx);
    use_alternatives(p, &mut alts, cx);

    if alts.is_empty() {
        // One that only sends everybody to HTTPS is told by the sites there (`plain`).
        if super::plain::to_https(p).is_none_or(|r| !r.always) {
            cx.diags.warn(
                p.line,
                "фронтенд без правил маршрутизации: сайты не созданы",
            );
        }
        return Vec::new();
    }
    let mut hosts = host_list(&alts);
    if let Some(line) = any_host(&alts) {
        hosts.push(("*".into(), line));
    }

    let client_auth = match client_auth_of(p, cx) {
        Ok(c) => c,
        Err(()) => return Vec::new(),
    };
    let headers_front = frontend_header_rules(p);
    let page_acls = alts.iter().filter_map(|a| if let AltAction::Use(name) = &a.action { backends.get(name.as_str()) } else { None });
    let page_acls = page_acls.filter(|b| b.servers.is_empty() && b.stats.line.is_some()).map(|b| b.acls.as_slice()).collect();
    let base = SiteBase { tls, http_request, http_response, page_acls };
    let mut sites = Vec::new();
    let mut named = nameable(p, &alts, backends, &headers_front, cx);
    let named_backs: Vec<&Proxy> = named.iter().map(|(_, back)| *back).collect();
    for (host, host_line) in &hosts {
        let (mut routes, mut used) = host_routes(p, &alts, host, backends, &headers_front, cx);
        if routes.is_empty() {
            continue;
        }
        let uses_named = routes.iter().any(|r| matches!(&r.action, Action::Use(_)));
        // One site holds the `by_name: only` routes for all; every site that actually invokes a
        // dynamic `use_route` still inherits site-level options from the target backends.
        for (route, back) in named.drain(..) {
            routes.insert(routes.len() - 1, route);
            if !used.iter().any(|u| std::ptr::eq(*u, back)) {
                used.push(back);
            }
        }
        if uses_named {
            for &back in &named_backs {
                if !used.iter().any(|u| std::ptr::eq(*u, back)) {
                    used.push(back);
                }
            }
        }
        check_front_native(&front_rules, &used, cx);
        cache_use_order(p, &used, caches, cx);
        let mut site = build_site(p, &base, host, routes, &used, caches, cx);
        if site_opts::apply(&mut site, p, &used, client_auth.clone(), pages, cx).is_none() {
            continue;
        }
        validate_site(&site, p, &used, lists, cx);
        sites.push((site, *host_line));
    }

    sites
}

fn front_alternatives(p: &Proxy, front_rules: &[&HttpRule], cx: &mut Ctx<'_>) -> FrontRules {
    let mut alts: Vec<Alt> = Vec::new();
    let mut site_req: Vec<RuleText> = Vec::new();
    let mut site_resp: Vec<RuleText> = Vec::new();
    // Нативный redirect — маршрут, а он выбирается после правил сайта. Правило «как есть» после
    // него уже не стоит на своём месте: см. проверку ниже.
    let mut native_redirect: Option<usize> = None;
    let mut push_req = |text: &str,
                        line: usize,
                        native_redirect: Option<usize>,
                        cx: &mut Ctx<'_>| {
        if native_redirect.is_some() {
            cx.diags.error(line, "правило стоит после redirect (location), который переносится маршрутом: UniProxy выполняет правила сайта раньше редиректа, порядок не сохранить");
        }
        site_req.push(rule_text(text, line));
    };
    // Сначала все http-request redirect фронтенда, затем use_backend, затем default.
    // If an earlier `http-request allow` short-circuits request rules, later redirects stay in
    // `site_req` so `allow` still skips them as in HAProxy.
    let mut saw_allow = false;
    for rule in front_rules {
        match &rule.action {
            HttpAction::Redirect { to, code, text } => match if saw_allow { None } else { silent_dnf(&rule.cond, p, cx) } {
                Some(dnf) => {
                    native_redirect.get_or_insert(rule.line);
                    alts.push(Alt {
                        dnf,
                        action: AltAction::Redirect {
                            to: to.clone(),
                            code: *code,
                        },
                        line: rule.line,
                    });
                }
                None => push_req(text, rule.line, native_redirect, cx),
            },
            HttpAction::Verbatim {
                response: true,
                text,
            } => {
                site_resp.push(rule_text(text, rule.line));
            }
            HttpAction::Verbatim {
                response: false,
                text,
            } => {
                if text.split_whitespace().next() == Some("allow") {
                    saw_allow = true;
                }
                push_req(text, rule.line, native_redirect, cx);
            }
            HttpAction::SetHeader { .. } | HttpAction::DelHeader { .. } => {}
        }
    }
    FrontRules { alts, http_request: site_req, http_response: site_resp }
}

/// The statistics page of the frontend: for every host, after what `http-request redirect` sends away
/// and before the `redirect` lines and the choice of a backend.
fn page_alternative(p: &Proxy, alts: &mut Vec<Alt>, cx: &mut Ctx<'_>) {
    // Nobody gets past a frontend that sends everybody to HTTPS.
    if super::plain::to_https(p).is_some_and(|r| r.always) {
        return;
    }
    if let (Some(page), Some(line)) = (stats_page::route_of(p, cx), p.stats.line) {
        let at = alts.iter().position(|a| p.stats.redirects.contains(&a.line)).unwrap_or(alts.len());
        alts.insert(at, Alt { dnf: vec![Vec::new()], action: AltAction::Stats(Box::new(page)), line });
    }
}

fn use_alternatives(p: &Proxy, alts: &mut Vec<Alt>, cx: &mut Ctx<'_>) {

    for u in &p.uses {
        if let Some(dnf) = route_dnf(u, p, cx) {
            let backend = u.backend.clone();
            alts.push(Alt {
                dnf,
                action: if backend.contains('%') { AltAction::Named(backend) } else { AltAction::Use(backend) },
                line: u.line,
            });
        }
    }
    if let Some((name, line)) = default_target(p) {
        alts.push(Alt {
            dnf: vec![Vec::new()],
            action: AltAction::Use(name),
            line,
        });
    }

}

/// Строка первого правила, которое подходит любому хосту (`default_backend`, `use_backend` без
/// условия на хост): из него получается сайт `"*"`.
fn any_host(alts: &[Alt]) -> Option<usize> {
    alts.iter().find(|a| a.dnf.iter().any(|set| host_of(set).is_none())).map(|a| a.line)
}

fn host_list(alts: &[Alt]) -> Vec<(String, usize)> {
    // Хосты в порядке первого появления.
    let mut hosts: Vec<(String, usize)> = Vec::new();
    for alt in alts {
        for set in &alt.dnf {
            if let Some(h) = host_of(set)
                && !hosts.iter().any(|(x, _)| x == h)
            {
                hosts.push((h.to_string(), alt.line));
            }
        }
    }

    hosts
}

fn host_matches(rule_host: &str, site_host: &str) -> bool {
    if rule_host == site_host {
        return true;
    }
    if let Some(suffix) = rule_host.strip_prefix('*') {
        return site_host.len() > suffix.len() && site_host.ends_with(suffix);
    }
    false
}

fn host_routes<'a>(
    p: &Proxy,
    alts: &[Alt],
    host: &str,
    backends: &HashMap<&str, &'a Proxy>,
    front_headers: &[(String, Option<String>)],
    cx: &mut Ctx<'_>,
) -> (Vec<Route>, Vec<&'a Proxy>) {

    let mut routes: Vec<Route> = Vec::new();
    let mut used: Vec<&Proxy> = Vec::new();
    for alt in alts {
        for set in &alt.dnf {
            if host_of(set).is_some_and(|h| !host_matches(h, host)) {
                continue;
            }
            let matcher = matcher_of(set, alt.line);
            if let AltAction::Use(name) = &alt.action
                && let Some(back) = backends.get(name.as_str()).filter(|b| b.mode == Mode::Http)
            {
                let page = stats_page::of_backend(p, back, &matcher, cx);
                routes.extend(page.filter(|page| !routes.contains(page)));
                if back.servers.is_empty() && back.stats.line.is_some() {
                    continue;
                }
            }
            let route = match &alt.action {
                AltAction::Stats(page) => Some(Route { matcher, ..(**page).clone() }),
                AltAction::Named(format) => Some(share::reference(matcher, format, alt.line)),
                AltAction::Redirect { to, code } => Some(Route {
                    name: None,
                    by_name: ByName::No,
                    matcher,
                    action: Action::Redirect(Redirect {
                        to: to.clone(),
                        code: *code,
                    }),
                    headers: HeaderRules::default(),
                    response_headers: HeaderRules::default(),
                    http_request: Vec::new(),
                    http_response: Vec::new(),
                    http_after_response: Vec::new(),
                    spoe: Vec::new(),
                    forward_auth: Default::default(),
                    tracing: None,
                    max_body: None,
                }),
                AltAction::Use(name) => {
                    proxy_route(p, name, alt.line, backends, front_headers, cx).map(|mut parts| {
                        // One backend is one proxy: only its first route carries the id and guid.
                        if let Some(b) = backends.get(name.as_str())
                            && !used.iter().any(|u| std::ptr::eq(*u, *b))
                        {
                            used.push(*b);
                        } else {
                            parts.proxy.ident = Default::default();
                        }
                        parts.route(name, matcher)
                    })
                }
            };
            if let Some(route) = route
                && !routes.contains(&route)
            {
                routes.push(route);
            }
        }
    }

    (routes, used)
}

/// Маршрут на бэкенд `name` из фронтенда `front` (HTTP).
fn proxy_route(
    front: &Proxy,
    name: &str,
    line: usize,
    backends: &HashMap<&str, &Proxy>,
    front_headers: &[(String, Option<String>)],
    cx: &mut Ctx<'_>,
) -> Option<Parts> {
    let Some(back) = backends.get(name).copied() else {
        cx.diags.error(line, format!("бэкенд \"{name}\" не найден"));
        return None;
    };
    if back.mode != Mode::Http {
        let mode_name = if back.mode == Mode::Spop { "spop" } else { "tcp" };
        cx.diags.error(
            line,
            format!("бэкенд \"{name}\" в режиме {mode_name}, фронтенд в режиме http: режимы не совпадают"),
        );
        return None;
    }
    if !std::ptr::eq(front, back)
        && back.kind == Kind::Listen
        && back.http_rules.iter().any(|r| r.frontend)
    {
        cx.diags.error(back.line, format!("listen \"{name}\" служит бэкендом другого фронтенда: его правила http не переносятся"));
        return None;
    }
    // Disabled servers stay: they start in maintenance and `enable server` brings them in. A backend
    // whose servers are all disabled answers 503 until then, as in HAProxy.
    let all: Vec<&crate::interp::Server> = back.servers.iter().collect();
    if all.is_empty() {
        cx.diags.error(back.line, format!("в бэкенде \"{name}\" нет серверов"));
        return None;
    }
    let mut backends_out = backend_list(&all, cx)?;
    let health = health_of(back, &all, &mut backends_out, false, cx)?;
    let timeouts = http_timeouts(front, back);
    let balance = back.balance.as_ref().map(|(b, _)| b.clone()).unwrap_or(Balance::RoundRobin);
    if let Some((_, line)) = back.balance.as_ref().filter(|(b, _)| matches!(b, Balance::RdpCookie(_) | Balance::Hash(_))) {
        cx.diags.error(*line, "balance rdp-cookie и hash <выражение> только в tcp: у HTTP-маршрута нет RDP-cookie и выражений TCP");
        return None;
    }
    super::persist::check_hash(back, &balance, &backends_out, cx);
    let hash = hash_of(back, cx);
    let headers = headers_from(front_headers, &backend_header_rules(back));
    let back_rules: Vec<&HttpRule> = back.http_rules.iter().filter(|r| !r.frontend).collect();
    header_order(&back_rules, cx);
    // HAProxy adds X-Forwarded-For after the rules of the backend, so these come last.
    let mut req = verbatim_texts(&back_rules, false);
    let xff_rules = super::forwardfor::rules(front, back, cx);
    if !xff_rules.is_empty()
        && let Some(allow) = req.iter().find(|r| r.text.split_whitespace().next() == Some("allow"))
    {
        cx.diags.warn(
            allow.line,
            "http-request allow останавливает правила маршрута раньше правил option forwardfor: для разрешённых запросов заголовок forwardfor не добавляется",
        );
    }
    req.extend(xff_rules);
    let resp = verbatim_texts(&back_rules, true);
    let after = site_opts::after_response_of(front, back, cx)?;
    let mut proxy = ProxyOut::new(Vec::new());
    proxy.ident = back.ident.clone();
    proxy.alerts = super::alerts::of(back, cx.diags);
    apply_http(&mut proxy, front, back, &all, &mut backends_out, cx)?;
    // `http-reuse never`: no idle connection is kept, so no connection is shared by two clients.
    if back.reuse_never.is_some() {
        proxy.pool_max_conn = Some(0);
    }
    // Only those who come from another proxy pass it over.
    proxy.be_unpublished = back.persist.be_unpublished.is_some() && !std::ptr::eq(front, back);
    proxy.force_be_switch = front.persist.force_be_switch.iter().map(|c| c.text.clone()).collect();
    let backend_tls = share_tls(&all, &mut backends_out, true, &health, cx)?;
    proxy.server_socket = share_sockets(back, &mut backends_out);
    proxy.backends = backends_out;
    proxy.balance = balance;
    proxy.hash = hash;
    proxy.health = health;
    proxy.timeouts = timeouts;
    proxy.backend_tls = backend_tls;
    proxy.fastcgi = crate::fcgi::use_of(back, &all, cx.diags)?;
    // Attach backend-only SPOE filters on the route (excluding engines already on the site).
    let spoe = back
        .spoe_engines
        .iter()
        .filter(|e| !front.spoe_engines.iter().any(|fe| fe.text == e.text))
        .cloned()
        .collect();
    Some(Parts {
        proxy,
        headers,
        req,
        resp,
        after,
        spoe,
    })
}

