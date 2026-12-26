//! `stats enable` and its like: the page of a section becomes a route of the sites, before the other
//! routes, as HAProxy looks at `stats uri` before it chooses a backend.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use uniproxy_config::model::{Action, Matcher, NamedText, Route, RuleText, Site, StatsPage, TcpListener};
use uniproxy_config::stats_guard;

use super::rules::{rule_text, that_end_with_themselves, verbatim_texts};
use crate::interp::{Ctx, HttpRule, Mode, Proxy};

/// A section that only shows statistics: `listen stats` with an address of its own.
pub(super) fn is_all(p: &Proxy) -> bool {
    p.stats.line.is_some() && p.mode == Mode::Http && p.is_frontend() && p.servers.is_empty() && p.uses.is_empty() && p.default_backend.is_none()
}

/// The sections: if there is a page, their servers keep their names for it.
pub(super) fn with_names(proxies: &[Proxy]) -> Vec<Proxy> {
    let mut all = proxies.to_vec();
    if all.iter().any(|p| p.stats.line.is_some()) {
        all.iter_mut().flat_map(|p| &mut p.servers).for_each(|s| s.params.more.keeps_name = true);
    }
    all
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
    if !s.rules.is_empty() {
        http_request = that_end_with_themselves(http_request);
    }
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
    Some(Route { http_request, ..Route::of(Action::Stats(page)) })
}

/// The page of the backend `back` where `front` sends the requests that fit `matcher`. `None`: it has
/// none, or no request gets there.
pub(super) fn of_backend(front: &Proxy, back: &Proxy, matcher: &Matcher, cx: &mut Ctx<'_>) -> Option<Route> {
    let line = back.stats.line?;
    let hidden = front.stats.line.is_some() && back.stats.uri().starts_with(front.stats.uri());
    if std::ptr::eq(front, back) || hidden || !StatsPage::may_be_at(back.stats.uri(), &matcher.path) {
        return None;
    }
    if let Some(r) = back.http_rules.iter().find(|r| r.frontend) {
        cx.diags.error(r.line, format!("listen \"{}\" служит бэкендом другого фронтенда: его правила http перед страницей stats не переносятся", back.name.as_deref().unwrap_or("")));
        return None;
    }
    if back.servers.is_empty() && back.stats.uri() != "/" {
        cx.diags.warn(line, "бэкенд только со страницей stats: остальные его запросы в HAProxy получают 503, здесь они идут к следующим маршрутам");
    }
    Some(Route { matcher: matcher.clone(), ..route_of(back, cx)? })
}

/// Without a login the page says that it is for all, and lets nobody change anything.
/// `rules`: those on the clients of its address, with their ACLs.
pub(super) fn guard(site: &mut Site, rules: &[RuleText], acls: &[NamedText], cx: &mut Ctx<'_>) {
    let judged: Vec<Option<(bool, bool)>> = site
        .routes
        .iter()
        .map(|r| {
            let Action::Stats(page) = &r.action else { return None };
            let guarded = stats_guard::is_guarded(site, r, rules, acls);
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
/// `fronts`: what each section of `mode http` with an address is called here.
pub(super) fn scopes(sites: &mut [Site], tcp: &[TcpListener], proxies: &[Proxy], fronts: &HashMap<String, Vec<String>>, cx: &mut Ctx<'_>) {
    let routes: HashSet<String> = sites.iter().flat_map(|s| &s.routes).filter_map(|r| r.name.as_ref()).map(|n| n.name.clone()).collect();
    let mut said = HashSet::new();
    for page in sites.iter_mut().flat_map(|s| &mut s.routes).filter_map(|r| if let Action::Stats(p) = &mut r.action { Some(p) } else { None }) {
        let mut scope: Vec<String> = Vec::new();
        for name in std::mem::take(&mut page.scope) {
            let mut here = names_of(&name, &routes, tcp, proxies, fronts);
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
fn names_of(name: &str, routes: &HashSet<String>, tcp: &[TcpListener], proxies: &[Proxy], fronts: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut out = fronts.get(name).cloned().unwrap_or_default();
    for p in proxies.iter().filter(|p| p.name.as_deref() == Some(name)) {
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
