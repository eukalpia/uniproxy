//! TCP-фронтенд: по одному слушателю на bind. `default_backend` (или безусловный `use_backend`) — пул
//! слушателя; каждый `use_backend X if ...` — маршрут со своим пулом, в порядке правил.

use super::backend::{backend_list, hash_of, share_sockets, share_tls};
use super::bind_tls;
use super::health::health_of;
use super::listen::limit;
use super::persist::{ListenerPins, check_tcp, tcp_pins};
use super::rules::{rule_text, select_acls};
use super::timeouts::tcp_timeouts;
use super::validate::check_auth;
use crate::extras::SRC_FILE;
use crate::interp::tcp::is_content_or_delay;
use crate::interp::{Bind, CondSrc, Ctx, Mode, Proxy, Server};
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{Balance, ByName, HashConfig, ListenOptions, NamedText, RuleText, TcpClientTimeouts, TcpListener, TcpLogging, TcpPool, TcpRoute, Transparent};
use uniproxy_core::tcp_rules::{EntryInput, EntryTarget, PoolInput, TcpRules};

/// Разбор сообщения вида `haproxy.cfg:N: текст` или `haproxy.cfg:N, byte K: текст` в (строка, текст).
pub(super) fn locate(msg: &str) -> (usize, String) {
    let prefix = format!("{SRC_FILE}:");
    let Some(rest) = msg.strip_prefix(&prefix) else {
        return (0, msg.to_string());
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let Ok(line) = digits.parse::<usize>() else {
        return (0, msg.to_string());
    };
    let mut tail = &rest[digits.len()..];
    if let Some(t) = tail.strip_prefix(", byte ") {
        tail = t.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    (line, tail.strip_prefix(": ").unwrap_or(tail).to_string())
}

/// The backends that a TCP frontend names: its default one and the ones of its `use_backend` rules.
pub(super) fn backend_names(p: &Proxy) -> Vec<String> {
    let mut names: Vec<String> = p.default_backend.iter().map(|(n, _)| n.clone()).collect();
    names.extend(p.uses.iter().map(|u| u.backend.clone()));
    names.sort();
    names.dedup();
    names
}

/// A backend that two or more TCP frontends use is a pool in each of them. Their limits (the
/// `maxconn` of its servers, the queue) are then counted apart, and the importer says so.
pub(super) fn share_note(users: &HashMap<String, Vec<usize>>, cx: &mut Ctx<'_>) {
    let mut names: Vec<(&String, &Vec<usize>)> = users.iter().filter(|(_, lines)| lines.len() > 1).collect();
    names.sort();
    for (name, lines) in names {
        let first = lines[0];
        for line in &lines[1..] {
            cx.diags.warn(
                *line,
                format!("примечание: бэкенд \"{name}\" используют несколько TCP-фронтендов (первый на строке {first}); у каждого свой пул серверов, поэтому лимиты серверов (maxconn, очередь) не общие между ними; id и guid бэкенда получил только первый фронтенд, остальные маршруты получают автоматические"),
            );
        }
    }
}

fn check_http_in_tcp(p: &Proxy, cx: &mut Ctx<'_>) {
    for r in &p.http_rules {
        if r.inherited {
            cx.diags.warn(r.line, "унаследованные правила http-request/http-response в TCP-режиме не действуют");
        } else {
            cx.diags.error(r.line, "правила http-request и http-response в TCP-режиме не переносятся");
        }
    }
    for r in &p.site.after_response {
        if r.inherited {
            cx.diags.warn(r.line, "унаследованное правило http-after-response в TCP-режиме не действует");
        } else {
            cx.diags.error(r.line, "правило http-after-response в TCP-режиме не переносится");
        }
    }
    if let Some((_, line)) = p.site.restrict {
        cx.diags.error(line, "http-restrict-req-hdr-names в TCP-режиме не переносится");
    }
    for c in &p.cache_refs {
        cx.diags.error(c.line, "cache-use и cache-store в TCP-режиме не переносятся");
    }
}

fn tcp_front_checks(p: &Proxy, cx: &mut Ctx<'_>) -> bool {
    check_http_in_tcp(p, cx);
    for r in &p.quic_rules {
        if !r.inherited {
            cx.diags.error(r.line, "quic-initial в TCP-режиме не переносится");
        }
    }
    for c in &p.persist.force_be_switch {
        cx.diags.error(c.line, "force-be-switch в TCP-режиме не переносится");
    }
    if p.binds.is_empty() {
        cx.diags
            .warn(p.line, "TCP-фронтенд без bind: listener не создан");
        return false;
    }
    true
}

/// What a route of a TCP frontend gives a client: the pool of a backend, or the pool of the route
/// that a name gives (`use_route`). `by_name` says whether a name may give the route.
enum Give {
    Pool { backend: String, by_name: ByName },
    Use(RuleText),
}

/// A route of the frontend, as the rules write it, before its pool is built.
struct RouteSpec {
    name: String,
    line: usize,
    cond: Option<RuleText>,
    give: Give,
}

/// Where a TCP frontend sends its clients: the default backend (the listener's own pool), and
/// its routes in the order of the rules.
struct Targets {
    default: Option<(String, usize)>,
    routes: Vec<RouteSpec>,
}

/// The condition of a `use_backend` line, as the line writes it (`if ...` or `unless ...`): the
/// words of the line keep their quotes and backslashes, so the text is taken from the line.
fn condition_text(text: &str, line: usize, cx: &mut Ctx<'_>) -> Option<RuleText> {
    if text.trim().is_empty() {
        cx.diags.error(line, "use_backend: условие пустое");
        return None;
    }
    Some(RuleText { text: text.trim().to_string(), file: SRC_FILE.to_string(), line, col: 1 })
}

/// A `use_backend` target as a rule text (a backend name, or a `%[...]` format).
fn target_text(text: &str, line: usize) -> RuleText {
    RuleText { text: text.to_string(), file: SRC_FILE.to_string(), line, col: 1 }
}

fn tcp_targets(p: &Proxy, cx: &mut Ctx<'_>) -> Option<Targets> {
    let mut routes: Vec<RouteSpec> = Vec::new();
    let mut default: Option<(String, usize)> = None;
    for u in &p.uses {
        if default.is_some() {
            cx.diags.warn(u.line, "правило use_backend не используется: раньше сработает другое правило");
            continue;
        }
        // A dynamic rule names a route for the client: a name that no route has is the default pool.
        if u.backend.contains("%[") {
            let cond = match &u.cond {
                CondSrc::Always => None,
                CondSrc::Words(_, line, _) => Some(condition_text(&u.text, *line, cx)?),
                CondSrc::Prims(..) => {
                    cx.diags.error(u.line, "условная маршрутизация в TCP: это условие HTTP-карты не переносится в TCP");
                    continue;
                }
            };
            routes.push(RouteSpec { name: format!("rule-{}", u.line), line: u.line, cond, give: Give::Use(target_text(&u.backend, u.line)) });
            continue;
        }
        match &u.cond {
            CondSrc::Always => default = Some((u.backend.clone(), u.line)),
            CondSrc::Words(_, line, _) => {
                let cond = condition_text(&u.text, *line, cx)?;
                // A backend that is already a pool of this frontend gives its pool again: the rule
                // takes that route, with its own condition, and the pool is one.
                let first = routes.iter().any(|r| matches!(&r.give, Give::Pool { backend, .. } if *backend == u.backend));
                let (name, give) = if first {
                    (format!("rule-{}", line), Give::Use(target_text(&u.backend, *line)))
                } else {
                    (u.backend.clone(), Give::Pool { backend: u.backend.clone(), by_name: ByName::No })
                };
                routes.push(RouteSpec { name, line: *line, cond: Some(cond), give });
            }
            CondSrc::Prims(..) => cx.diags.error(u.line, "условная маршрутизация в TCP: это условие HTTP-карты не переносится в TCP"),
        }
    }
    if default.is_none() {
        default = p.default_backend.clone();
    }
    if default.is_none() && routes.is_empty() {
        default = super::default_target(p);
    }
    if default.is_none() && routes.is_empty() {
        cx.diags.error(p.line, "TCP-фронтенд без бэкенда");
        return None;
    }
    Some(Targets { default, routes })
}

/// The backends that a `%[...]` rule can name (its text begins and ends with what the format has
/// around the name) are routes of the frontend too: a name gives them. A route of such a backend
/// that a rule names already is `by_name`; the others are named only (`by_name: only`).
fn add_nameable(routes: &mut Vec<RouteSpec>, backends: &HashMap<&str, &Proxy>) {
    let formats: Vec<(&str, &str)> = routes
        .iter()
        .filter_map(|r| match &r.give {
            Give::Use(t) if t.text.contains("%[") => {
                let end = if t.text.contains(']') { t.text.rsplit(']').next().unwrap_or("") } else { "" };
                Some((t.text.split('%').next().unwrap_or(""), end))
            }
            _ => None,
        })
        .collect();
    if formats.is_empty() {
        return;
    }
    let fits = |n: &str| formats.iter().any(|(begin, end)| n.len() >= begin.len() + end.len() && n.starts_with(begin) && n.ends_with(end));
    let mut named: Vec<(&str, &Proxy)> = backends.iter().map(|(n, b)| (*n, *b)).filter(|(n, b)| fits(n) && b.mode == Mode::Tcp && !b.servers.is_empty()).collect();
    named.sort_by_key(|(_, b)| b.line);
    for (n, b) in named {
        match routes.iter_mut().find(|r| matches!(&r.give, Give::Pool { backend, .. } if backend == n)) {
            Some(r) => {
                if let Give::Pool { by_name, .. } = &mut r.give {
                    *by_name = ByName::Yes;
                }
            }
            None => routes.push(RouteSpec { name: n.to_string(), line: b.line, cond: None, give: Give::Pool { backend: n.to_string(), by_name: ByName::Only } }),
        }
    }
}

/// The `tcp-request content` rules of a `mode tcp` backend, as the listener takes them. A backend's
/// rules run after its pool is chosen; without routes that is the listener's own pool, and its rules
/// are the listener's (at the end of `tcp_request`). For `listen` (`front == back`) the rules are
/// already on `front`, so they are not duplicated.
fn backend_rules(front: &Proxy, name: &str, backends: &HashMap<&str, &Proxy>, cx: &mut Ctx<'_>) -> Vec<RuleText> {
    let Some(back) = backends.get(name).copied().filter(|b| b.mode == Mode::Tcp) else { return Vec::new() };
    if std::ptr::eq(front, back) {
        return Vec::new();
    }
    for r in &back.tcp_response {
        let already_on_front = r.inherited && front.tcp_response.iter().any(|fr| fr.inherited && fr.line == r.line);
        if !already_on_front {
            cx.diags.error(r.line, "tcp-response в backend TCP не переносится: правила ответа задаются у слушателя");
        }
    }
    back.tcp_rules
        .iter()
        .filter(|r| {
            let already_on_front = r.inherited && front.tcp_rules.iter().any(|fr| fr.inherited && fr.line == r.line);
            !already_on_front && is_content_or_delay(&r.text)
        })
        .map(|r| rule_text(&r.text, r.line))
        .collect()
}

fn tcp_rules_checked(
    p: &Proxy,
    routes: &[RouteSpec],
    backend: &[RuleText],
    used_backends: &[&Proxy],
    lists: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Option<(Vec<NamedText>, Vec<RuleText>, Vec<RuleText>)> {
    // tcp-request → `tcp.tcp_request`, ACL, которые на них ссылаются → `tcp.acls`. Проверка тем же
    // путём, что сервис: `TcpRules::compile_pools`. Ошибки приходят строками `haproxy.cfg:N: ...`.
    let tcp_lines: Vec<RuleText> = p
        .tcp_rules
        .iter()
        .map(|r| rule_text(&r.text, r.line))
        .chain(backend.iter().cloned())
        .collect();
    // tcp-response: `content ...` and `inspect-delay`, as the listener takes them.
    let response_lines: Vec<RuleText> = p.tcp_response.iter().map(|r| rule_text(&r.text, r.line)).collect();
    let mut tcp_texts: Vec<&str> = tcp_lines
        .iter()
        .chain(&response_lines)
        .map(|r| r.text.as_str())
        .collect();
    tcp_texts.extend(routes.iter().filter_map(|r| r.cond.as_ref()).map(|c| c.text.as_str()));
    for b in used_backends {
        tcp_texts.extend(b.persist.conditions().map(|c| c.text.as_str()));
        tcp_texts.extend(b.stick.iter().filter_map(|s| s.cond.as_ref()).map(|c| c.text.as_str()));
    }
    let mut acl_sources: Vec<&[crate::interp::AclDef]> = vec![&p.acls];
    for b in used_backends {
        if !std::ptr::eq(p, *b) {
            acl_sources.push(&b.acls);
        }
    }
    let tcp_acls = select_acls(&tcp_texts, &acl_sources, cx);
    for a in &tcp_acls {
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    for r in tcp_lines.iter().chain(&response_lines) {
        check_auth(&r.text, r.line, lists, cx);
    }
    for c in routes.iter().filter_map(|r| r.cond.as_ref()) {
        check_auth(&c.text, c.line, lists, cx);
    }
    let mut acls = cx.acls.clone();
    for a in &tcp_acls {
        if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
            cx.diags.error(a.body.line, format!("acl {}: {}", a.name, e.message));
        }
    }
    for b in used_backends {
        for c in b.persist.conditions().chain(b.stick.iter().filter_map(|s| s.cond.as_ref())) {
            if let Err(e) = acls.condition(&c.text) {
                cx.diags.error(c.line, format!("условие «{}» не принимает UniProxy: {}", c.text, e.message));
            }
            check_auth(&c.text, c.line, lists, cx);
        }
    }
    let (pools, entries) = pools_and_entries(routes);
    if let Err(msg) = TcpRules::compile_pools(&tcp_acls, &tcp_lines, &response_lines, cx.acls.clone(), pools, entries) {
        for m in msg.lines() {
            let (line, text) = locate(m);
            cx.diags.error(line, text);
        }
        return None;
    }
    Some((tcp_acls, tcp_lines, response_lines))
}

/// The pools of a frontend (the listener's own first, then its routes that have one, in order) and
/// the entries of its routes, as the rules compile them.
fn pools_and_entries(routes: &[RouteSpec]) -> (Vec<PoolInput<'_>>, Vec<EntryInput<'_>>) {
    let mut pools = vec![PoolInput { name: None, by_name: false, tuning: None, sticks: None, pins: None, instead: None }];
    let mut entries = Vec::new();
    for r in routes {
        match &r.give {
            Give::Pool { backend, by_name } => {
                pools.push(PoolInput { name: Some(backend.as_str()), by_name: *by_name != ByName::No, tuning: None, sticks: None, pins: None, instead: None });
                if *by_name != ByName::Only {
                    entries.push(EntryInput { cond: r.cond.as_ref(), target: EntryTarget::Pool(pools.len() - 1) });
                }
            }
            Give::Use(t) if t.text.contains('%') => entries.push(EntryInput { cond: r.cond.as_ref(), target: EntryTarget::Format(t) }),
            Give::Use(t) => entries.push(EntryInput { cond: r.cond.as_ref(), target: EntryTarget::Name(t) }),
        }
    }
    (pools, entries)
}

fn tcp_backend<'a>(backends: &HashMap<&str, &'a Proxy>, name: &str, line: usize, cx: &mut Ctx<'_>) -> Option<(&'a Proxy, Vec<&'a Server>)> {
    let Some(back) = backends.get(name).copied() else {
        cx.diags.error(line, format!("бэкенд \"{name}\" не найден"));
        return None;
    };
    if back.mode != Mode::Tcp {
        cx.diags.error(
            line,
            format!("бэкенд \"{name}\" в режиме http, фронтенд в режиме tcp: режимы не совпадают"),
        );
        return None;
    }
    check_http_in_tcp(back, cx);
    // Disabled servers stay, as in HTTP: they start in maintenance.
    let servers: Vec<&Server> = back.servers.iter().collect();
    if servers.is_empty() {
        cx.diags.error(back.line, format!("в бэкенде \"{name}\" нет серверов"));
        return None;
    }
    if let Some(s) = servers.iter().find(|s| s.params.redir.is_some()) {
        cx.diags.warn(s.line, "redir в TCP не переносится: перенаправить можно только запрос HTTP");
    }
    if let Some(s) = servers.iter().find(|s| s.params.maxqueue.unwrap_or(0) > 0) {
        cx.diags.warn(s.line, "maxqueue в TCP не переносится: у сервера нет закреплённых клиентов, которые ждали бы именно его");
    }
    Some((back, servers))
}

/// The pool of one backend: its servers, checks, pins, stick rules and timeouts to servers.
fn pool_of(p: &Proxy, name: &str, line: usize, backends: &HashMap<&str, &Proxy>, cx: &mut Ctx<'_>) -> Option<(TcpPool, TcpClientTimeouts)> {
    let (back, servers) = tcp_backend(backends, name, line, cx)?;
    if let Some(s) = servers.iter().find(|s| s.params.track.is_some()) {
        cx.diags.error(s.line, "track: в mode tcp не переносится, только у серверов HTTP");
        return None;
    }
    let mut backends_out = backend_list(&servers, cx)?;
    super::persist::minconns(&mut backends_out, &servers);
    let ListenerPins { use_server, force_persist, persist, redispatch } = tcp_pins(back, &servers, &mut backends_out, cx)?;
    backends_out.iter_mut().for_each(|b| (b.maxqueue, b.pool_name, b.redirect) = (0, None, None));
    let health = health_of(back, &servers, &mut backends_out, true, cx)?;
    let balance = tcp_balance(back, cx)?;
    let stick = tcp_stick(back, cx)?;
    let retries = tcp_retries(back, cx)?;
    let backend_tls = share_tls(&servers, &mut backends_out, false, &health, cx)?;
    let server_socket = share_sockets(back, &mut backends_out);
    if [&server_socket].into_iter().chain(backends_out.iter().filter_map(|b| b.own_socket.as_deref())).any(|s| matches!(s.transparent, Some(Transparent::Format(_)))) {
        cx.diags.error(back.line, format!("usesrc hdr_ip(...) в бэкенде \"{name}\": в TCP нет заголовков, HAProxy не соединил бы никого"));
    }
    check_tcp(back, cx);
    if let Some(l) = back.persist.be_unpublished.filter(|_| !std::ptr::eq(p, back)) {
        cx.diags.error(l, "be-unpublished: у слушателя TCP нет другого бэкенда, пропустить этот нельзя");
        return None;
    }
    warn_tcp_pool(&servers, cx);
    let (pool_timeouts, client) = tcp_timeouts(p, back);
    let pool = TcpPool {
        instead: None,
        alerts: super::alerts::of(back, cx.diags),
        backends: backends_out,
        balance,
        hash: hash_of(back, cx),
        health,
        timeouts: pool_timeouts,
        backend_tls,
        allbackups: back.persist.allbackups.is_some(),
        server_state: crate::server_state::pool_state(back, cx)?,
        persist_rdp_cookie: back.persist.rdp_cookie.as_ref().map(|(name, _)| name.clone()),
        fullconn: back.persist.fullconn.map(|(n, _)| n as u32),
        use_server,
        force_persist,
        persist,
        redispatch,
        stick,
        retries,
        abort_on_close: back.persist.abort_on_close.unwrap_or(false),
        server_socket,
    };
    Some((pool, client))
}

/// TCP-фронтенд: по одному listener-у на bind.
pub(super) fn tcp_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    lists: &HashSet<String>,
    given: &mut HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<TcpListener> {
    if !tcp_front_checks(p, cx) {
        return Vec::new();
    }
    let Some(mut targets) = tcp_targets(p, cx) else {
        return Vec::new();
    };
    add_nameable(&mut targets.routes, backends);
    // The `tcp-request content` of the backends: the default one's go to the listener; a route's
    // would need its condition in the rules of its pool, which is not built: an error.
    let default_rules = targets.default.as_ref().map(|(n, _)| backend_rules(p, n, backends, cx)).unwrap_or_default();
    let route_backends: Vec<&str> = targets
        .routes
        .iter()
        .filter_map(|r| match &r.give {
            Give::Pool { backend, .. } => Some(backend.as_str()),
            Give::Use(_) => None,
        })
        .collect();
    let route_rules: Vec<RuleText> = route_backends.iter().flat_map(|b| backend_rules(p, b, backends, cx)).collect();
    if let Some(r) = default_rules.first().filter(|_| !targets.routes.is_empty()).or(route_rules.first()) {
        cx.diags.error(
            r.line,
            "tcp-request content в backend TCP при маршрутах не переносится: правила пула не получают условие маршрута",
        );
        return Vec::new();
    }
    let mut used_backends: Vec<&Proxy> = Vec::new();
    for name in targets.default.iter().map(|(n, _)| n.as_str()).chain(route_backends) {
        if let Some(&b) = backends.get(name)
            && !used_backends.iter().any(|u| std::ptr::eq(*u, b))
        {
            used_backends.push(b);
        }
    }
    let Some((tcp_acls, tcp_lines, response_lines)) = tcp_rules_checked(p, &targets.routes, &default_rules, &used_backends, lists, cx) else {
        return Vec::new();
    };
    // The listener's client timeouts come from its default backend; without one, from the frontend.
    let default_pool = match &targets.default {
        Some((name, line)) => match pool_of(p, name, *line, backends, cx) {
            Some(found) => found,
            None => return Vec::new(),
        },
        None => (empty_pool(), tcp_timeouts(p, p).1),
    };
    let (default_pool, client_timeouts) = default_pool;
    let mut routes = Vec::with_capacity(targets.routes.len());
    for r in &targets.routes {
        match &r.give {
            Give::Pool { backend, by_name } => {
                let Some((pool, _)) = pool_of(p, backend, r.line, backends, cx) else {
                    return Vec::new();
                };
                // HAProxy's `id` and `guid` of the backend are unique: the first frontend that uses
                // the backend gives them to its route; the others get automatic ones (`share_note`).
                let ident = if given.insert(backend.clone()) { backends.get(backend.as_str()).map(|b| b.ident.clone()).unwrap_or_default() } else { Default::default() };
                routes.push(TcpRoute { name: Some(r.name.clone()), ident, cond: r.cond.clone(), use_route: None, by_name: *by_name, pool });
            }
            // A route that gives the pool of another one: it has no pool of its own.
            Give::Use(target) => routes.push(TcpRoute { name: Some(r.name.clone()), ident: Default::default(), cond: r.cond.clone(), use_route: Some(target.clone()), by_name: ByName::No, pool: empty_pool() }),
        }
    }
    let max_connections = limit(p.maxconn, "maxconn", cx).unwrap_or(100_000);
    for b in p.binds.iter().filter(|b| b.extra.sock.idle_ping.is_some()) {
        cx.diags.warn(b.line, "bind idle-ping в TCP опущен: он действует только по HTTP/2, как и в HAProxy");
    }
    let Some(tls) = p.binds.iter().map(|b| bind_tls::of_tcp(b, cx)).collect::<Result<Vec<_>, _>>().ok() else {
        return Vec::new();
    };
    p.binds
        .iter()
        .zip(tls)
        .enumerate()
        .map(|(k, (b, tls))| TcpListener {
            log: None,
            // One proxy with several binds: the id and guid go to its first listener.
            ident: if k == 0 { p.ident.clone() } else { Default::default() },
            listen: b.addr.clone(),
            tls,
            client_timeouts: client_timeouts.clone(),
            acls: tcp_acls.clone(),
            tcp_request: tcp_lines.clone(),
            tcp_response: response_lines.clone(),
            accept_proxy: b.accept_proxy.into(),
            // The bind's own limit, and never more than the frontend's.
            max_connections: b.extra.sock.max_connections.map_or(max_connections, |own| own.min(max_connections)),
            max_connections_per_second: limit(p.session_rate, "rate-limit sessions", cx),
            listen_opts: accepted(p, b),
            logging: TcpLogging {
                on: p.logs.on,
                dontlog_normal: p.site.dontlog_normal.is_some(),
                dontlog_null: p.site.dontlog_null,
            },
            pool: default_pool.clone(),
            routes: routes.clone(),
            spoe: p.spoe_engines.clone(),
        })
        .collect()
}

/// The pool of a listener that has no default backend: no servers, so a client that no route
/// takes is closed (as HAProxy does for a frontend without a backend).
fn empty_pool() -> TcpPool {
    TcpPool {
        instead: None,
        server_state: Default::default(),
        backends: Vec::new(),
        balance: Balance::RoundRobin,
        hash: HashConfig::default(),
        health: uniproxy_config::model::HealthCheck::default(),
        timeouts: uniproxy_config::model::TcpTimeouts { connect: std::time::Duration::from_secs(5), idle: std::time::Duration::from_secs(60), queue: std::time::Duration::from_secs(5), server_fin: None },
        backend_tls: Default::default(),
        allbackups: false,
        fullconn: None,
        persist_rdp_cookie: None,
        use_server: Vec::new(),
        force_persist: Vec::new(),
        persist: false,
        redispatch: None,
        stick: Vec::new(),
        retries: 3,
        abort_on_close: false,
        server_socket: Default::default(),
        alerts: None,
    }
}

/// The `stick` lines of the backend, as the listener keeps them. `store-response` reads what a
/// server answers, and a TCP listener does not read that.
fn tcp_stick(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Vec<RuleText>> {
    let mut ok = true;
    for s in back.stick.iter().filter(|s| s.action == "store-response") {
        cx.diags.error(s.line, "stick store-response в TCP не поддерживается: ответ сервера TCP здесь не читается");
        ok = false;
    }
    let lines = super::stick::lines(back, cx)?;
    ok.then_some(lines)
}

fn accepted(p: &Proxy, b: &Bind) -> ListenOptions {
    let mut sock = ListenOptions { idle_ping: None, max_connections: None, ..b.extra.sock.clone() };
    p.sockets.accepted(&b.addr, &mut sock);
    sock.backlog = sock.backlog.or(p.backlog.map(|(n, _)| n));
    sock
}

fn tcp_retries(back: &Proxy, cx: &mut Ctx<'_>) -> Option<u32> {
    match back.retries {
        None => Some(3),
        Some((n, _)) if n <= 10 => Some(n as u32),
        Some((n, l)) => {
            cx.diags
                .error(l, format!("retries {n} вне диапазона 0..10"));
            None
        }
    }
}

fn tcp_balance(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Balance> {
    let Some((b, line)) = &back.balance else {
        return Some(Balance::RoundRobin);
    };
    match b {
        Balance::RoundRobin
        | Balance::LeastConn
        | Balance::Random
        | Balance::RandomDraws(_)
        | Balance::Source
        | Balance::First
        | Balance::StaticRr => Some(b.clone()),
        Balance::Hash(expr) if uniproxy_config::value::reads_http(expr) => {
            cx.diags.error(*line, format!("balance hash {expr}: выражение читает HTTP-запрос, в TCP его нет"));
            None
        }
        Balance::Hash(_) | Balance::RdpCookie(_) => Some(b.clone()),
        other => {
            let name = match other {
                Balance::Uri(_) => "uri".to_string(),
                Balance::Header(h) | Balance::HeaderDomain(h) => format!("hdr({h})"),
                Balance::UrlParam(_) => "url_param".to_string(),
                _ => "?".to_string(),
            };
            cx.diags.error(
                *line,
                format!("balance {name} в TCP не переносится: в TCP нет HTTP-признаков"),
            );
            None
        }
    }
}

/// Pool settings of servers are not carried to TCP: a warning, traffic does not change.
fn warn_tcp_pool(servers: &[&Server], cx: &mut Ctx<'_>) {
    for s in servers {
        let m = &s.params.more;
        if m.pool_max_conn.is_some() || m.pool_purge_delay.is_some() {
            cx.diags.warn(s.line, "pool-max-conn и pool-purge-delay в TCP не переносятся: пул соединений только у HTTP");
        }
        if m.pool_name.is_some() {
            cx.diags.warn(s.line, "pool-conn-name в TCP не переносится: соединения с сервером там не общие");
        }
    }
}
