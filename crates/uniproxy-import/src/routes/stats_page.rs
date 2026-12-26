//! `stats enable` and its like: the page of a section becomes a route of the sites, before the other
//! routes, as HAProxy looks at `stats uri` before it chooses a backend.

use std::collections::HashSet;
use std::time::Duration;

use uniproxy_config::model::{Action, ByName, HeaderRules, Matcher, Route, Site, StatsPage, TcpListener};
use uniproxy_config::stats_guard;

use super::front_rules::FrontRules;
use super::rules::{rule_text, verbatim_texts};
use crate::interp::{Ctx, HttpRule, Mode, Proxy};

/// A section that only shows statistics: `listen stats` with an address of its own.
pub(super) fn is_all(p: &Proxy) -> bool {
    p.stats.line.is_some() && p.mode == Mode::Http && p.is_frontend() && p.servers.is_empty() && p.uses.is_empty() && p.default_backend.is_none()
}

/// The sections without those pages that have an address which nothing else listens on: there is one
/// address for HTTP and one for HTTPS. Nothing but the page is lost, and it is said. If there is a page
/// left, the servers keep their names for it.
pub(super) fn with_an_address(proxies: &[Proxy], cx: &mut Ctx<'_>) -> Vec<Proxy> {
    let of = |all: bool, ssl: bool| {
        let sections = proxies.iter().filter(move |p| p.is_frontend() && p.mode == Mode::Http && is_all(p) == all);
        sections.flat_map(|p| &p.binds).find(move |b| b.ssl == ssl).map(|b| &b.addr)
    };
    let used = [false, true].map(|ssl| of(false, ssl).or_else(|| of(true, ssl)));
    let is_heard = |p: &Proxy| p.binds.iter().all(|b| used[usize::from(b.ssl)] == Some(&b.addr));
    let mut kept = Vec::with_capacity(proxies.len());
    for p in proxies {
        if is_all(p) && !is_heard(p) {
            cx.diags.warn(p.line, format!("страница статистики на отдельном адресе ({}) не переносится: UniProxy слушает один адрес HTTP и один HTTPS. Поставьте маршрут stats на нужный сайт или включите listen.admin", addresses(p)));
        } else {
            kept.push(p.clone());
        }
    }
    if kept.iter().any(|p| p.stats.line.is_some()) {
        kept.iter_mut().flat_map(|p| &mut p.servers).for_each(|s| s.params.more.keeps_name = true);
    }
    kept
}

fn addresses(p: &Proxy) -> String {
    p.binds.iter().map(|b| b.addr.to_string()).collect::<Vec<_>>().join(", ")
}

/// The route of the page of `p`, for whatever request; `None`: it has none.
pub(super) fn route_of(p: &Proxy, cx: &mut Ctx<'_>) -> Option<Route> {
    let line = p.stats.line?;
    let s = &p.stats;
    for redirect in s.redirects.iter().filter(|_| p.is_frontend()) {
        cx.diags.warn(*redirect, "redirect в HAProxy не действует на страницу stats, здесь перенаправляет и её запросы");
    }
    // Rules of a backend come before its page; those of a frontend are rules of the site.
    let own: Vec<&HttpRule> = p.http_rules.iter().filter(|r| !r.frontend).collect();
    let mut http_request = verbatim_texts(&own, false);
    http_request.extend(s.rules.iter().map(|(text, line)| rule_text(text, *line)));
    let own_name = p.name.clone().unwrap_or_default();
    let page = StatsPage {
        uri: s.uri().to_owned(),
        title: None,
        description: s.description.clone(),
        node: s.node.clone(),
        version: s.version,
        refresh: s.refresh.map(Duration::from_millis),
        // The names of HAProxy until `scopes`.
        scope: s.scope.iter().map(|(name, _)| if name == "." { own_name.clone() } else { name.clone() }).collect(),
        legends: s.legends,
        admin: s.admin.iter().map(|(text, line)| rule_text(text, *line)).collect(),
        public: false,
        line,
        col: 1,
    };
    Some(Route {
        name: None,
        by_name: ByName::No,
        matcher: Matcher::default(),
        action: Action::Stats(page),
        headers: HeaderRules::default(),
        response_headers: HeaderRules::default(),
        http_request,
        http_response: Vec::new(),
        http_after_response: Vec::new(),
        spoe: Vec::new(),
        forward_auth: Default::default(),
        tracing: None,
        max_body: None,
    })
}

/// The page of the backend `back` where `front` sends the requests that fit `matcher`. `None`: it has
/// none, or no request gets there.
pub(super) fn of_backend(front: &Proxy, back: &Proxy, matcher: &Matcher, cx: &mut Ctx<'_>) -> Option<Route> {
    let line = back.stats.line?;
    let hidden = front.stats.line.is_some() && back.stats.uri().starts_with(front.stats.uri());
    if std::ptr::eq(front, back) || hidden || !StatsPage::may_be_at(back.stats.uri(), &matcher.path) {
        return None;
    }
    if back.servers.is_empty() && back.stats.uri() != "/" {
        cx.diags.warn(line, "бэкенд только со страницей stats: остальные его запросы в HAProxy получают 503, здесь они идут к следующим маршрутам");
    }
    Some(Route { matcher: matcher.clone(), ..route_of(back, cx)? })
}

/// Without a login the page says that it is for all, and lets nobody change anything.
pub(super) fn guard(site: &mut Site, front: &FrontRules, cx: &mut Ctx<'_>) {
    let judged: Vec<Option<(bool, bool)>> = site
        .routes
        .iter()
        .map(|r| {
            let Action::Stats(page) = &r.action else { return None };
            let guarded = stats_guard::is_guarded(site, r, &front.rules, &front.acls);
            Some((guarded, guarded || stats_guard::admin_is_guarded(page, &site.acls)))
        })
        .collect();
    for (route, judged) in site.routes.iter_mut().zip(judged) {
        let (Action::Stats(page), Some((guarded, admin))) = (&mut route.action, judged) else { continue };
        if !guarded {
            page.public = true;
            cx.diags.warn(page.line, "страница статистики без входа и без условия по адресу: её видят все (public: true)");
        }
        if !admin && !page.admin.is_empty() {
            cx.diags.warn(page.admin[0].line, "stats admin без входа не переносится: менять серверы мог бы кто угодно. Добавьте stats auth или условие по адресу");
            page.admin.clear();
        }
    }
}

/// A site that a frontend has only for its page: for the hosts that no route names.
pub(super) fn is_page_only(site: &Site) -> bool {
    site.routes.iter().all(|r| matches!(r.action, Action::Stats(_)))
}

/// `lost` is a site with a page only, for a host that another frontend serves as well with `kept`. There
/// is one set of routes for a host, and it is that one.
pub(super) fn is_lost(lost: &Site, kept: &Site, same_transport: bool, cx: &mut Ctx<'_>) {
    let pages = |s: &Site| s.routes.iter().filter_map(|r| if let Action::Stats(p) = &r.action { Some(p.clone()) } else { None }).collect::<Vec<_>>();
    let there = pages(kept);
    for page in pages(lost).iter().filter(|p| !same_transport || !there.contains(p)) {
        cx.diags.warn(page.line, format!("страница статистики {} не переносится для хоста {}: его обслуживает другой фронтенд, а у хоста один набор маршрутов. Поставьте маршрут stats на его сайт", page.uri, lost.host));
    }
}

/// Puts the names of the frontends and routes here in the place of those of HAProxy.
pub(super) fn scopes(sites: &mut [Site], tcp: &[TcpListener], proxies: &[Proxy], cx: &mut Ctx<'_>) {
    let routes: HashSet<String> = sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.name.as_ref()).map(|n| n.name.clone()).collect();
    let mut said = HashSet::new();
    for page in sites.iter_mut().flat_map(|s| &mut s.routes).filter_map(|r| if let Action::Stats(p) = &mut r.action { Some(p) } else { None }) {
        let mut scope: Vec<String> = Vec::new();
        for name in std::mem::take(&mut page.scope) {
            let mut here = names_of(&name, &routes, tcp, proxies);
            if here.is_empty() {
                if said.insert((page.line, name.clone())) {
                    cx.diags.warn(page.line, format!("stats scope {name}: такого имени в статистике UniProxy нет"));
                }
                // It names nothing, which is less than no scope: that would show everything.
                here.push(name);
            }
            here.retain(|n| !scope.contains(n));
            scope.extend(here);
        }
        page.scope = scope;
    }
}

/// What the section `name` is called in the statistics.
fn names_of(name: &str, routes: &HashSet<String>, tcp: &[TcpListener], proxies: &[Proxy]) -> Vec<String> {
    let mut out = Vec::new();
    for p in proxies.iter().filter(|p| p.name.as_deref() == Some(name)) {
        if p.is_frontend() && p.mode == Mode::Http {
            out.extend(p.binds.iter().any(|b| !b.ssl).then(|| "http".to_owned()));
            out.extend((p.binds.iter().any(|b| b.ssl) || !p.quic.is_empty()).then(|| "https".to_owned()));
        }
        if p.is_frontend() && p.mode == Mode::Tcp {
            out.extend(p.binds.iter().filter(|b| tcp.iter().any(|l| l.listen == b.addr)).map(|b| format!("tcp:{}", b.addr)));
        }
        if p.is_backend() && p.mode == Mode::Tcp {
            // It is counted with the listeners that send to it.
            let to_it = proxies.iter().filter(|f| f.is_frontend() && f.mode == Mode::Tcp && super::tcp::backend_names(f).iter().any(|b| b == name));
            out.extend(to_it.flat_map(|f| &f.binds).map(|b| format!("tcp:{}", b.addr)));
        }
    }
    out.extend(routes.get(name).cloned());
    out
}
