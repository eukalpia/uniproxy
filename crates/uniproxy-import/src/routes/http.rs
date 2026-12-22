//! HTTP-фронтенд: маршруты сайтов по хостам и бэкенд каждого маршрута.

use super::backend::{backend_list, backend_tls_of, enabled_servers};
use super::default_target;
use super::headers::{backend_header_rules, frontend_header_rules, headers_from};
use super::health::health_of;
use super::host::{host_of, matcher_of};
use super::rate::rate_of;
use super::rules::{header_order, is_rate, mentions, rule_dnf, rule_text, silent_dnf, verbatim_texts};
use super::site::{build_site, tls_of, SiteBase};
use super::timeouts::http_timeouts;
use super::validate::validate_site;
use crate::cond::Dnf;
use crate::extras::CacheDef;
use crate::interp::{Ctx, HttpAction, HttpRule, Mode, Proxy};
use crate::sections::Kind;
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{
    Action, Balance, HeaderRules, Proxy as ProxyOut, Redirect, Route, RuleText, Site,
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
}

fn http_front_checks(p: &Proxy, cx: &mut Ctx<'_>) -> bool {
    if p.binds.is_empty() {
        cx.diags.warn(p.line, "фронтенд без bind: сайты не созданы");
        return false;
    }
    if let Some(b) = p.binds.iter().find(|b| b.accept_proxy) {
        cx.diags.error(b.line, "accept-proxy в HTTP-фронтенде не переносится: PROXY-заголовок поддержан только для TCP");
        return false;
    }
    if let Some(r) = p.tcp_rules.iter().find(|r| !r.inherited) {
        cx.diags.error(r.line, "tcp-request в HTTP-фронтенде не переносится: UniProxy принимает соединения в TCP-листенере");
        return false;
    }
    true
}

pub(super) fn http_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    caches: &HashMap<String, CacheDef>,
    lists: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<(Site, usize)> {
    if !http_front_checks(p, cx) {
        return Vec::new();
    }
    let tls = match tls_of(p, cx) {
        Some(t) => t,
        None => return Vec::new(),
    };

    let rate = match rate_of(p, cx) {
        Some(r) => r,
        None => return Vec::new(),
    };

    let front_rules: Vec<&HttpRule> = p.http_rules.iter().filter(|r| r.frontend).collect();
    header_order(&front_rules, cx);
    let FrontRules { mut alts, http_request, http_response } = front_alternatives(p, &front_rules, cx);
    use_alternatives(p, &mut alts, cx);

    if alts.is_empty() {
        cx.diags.warn(
            p.line,
            "фронтенд без правил маршрутизации: сайты не созданы",
        );
        return Vec::new();
    }
    let mut hosts = host_list(&alts);
    if let Some(line) = any_host(&alts) {
        if rate.is_some() && !hosts.is_empty() {
            cx.diags.warn(
                line,
                "хосты, которых нет в правилах фронтенда, не обслуживаются: лимит частоты в UniProxy задаётся на сайт, а в HAProxy он один на все хосты",
            );
        } else {
            hosts.push(("*".into(), line));
        }
    }

    let headers_front = frontend_header_rules(p);
    let base = SiteBase { tls, rate, http_request, http_response };
    let mut sites = Vec::new();
    for (host, host_line) in &hosts {
        let (routes, used) = host_routes(p, &alts, host, backends, &headers_front, cx);
        if routes.is_empty() {
            continue;
        }
        check_front_native(&front_rules, &used, cx);
        let site = build_site(p, &base, host, routes, &used, caches, cx);
        validate_site(&site, lists, cx);
        sites.push((site, *host_line));
    }

    if base.rate.is_some() && sites.len() > 1 {
        let line = p
            .http_rules
            .iter()
            .find(|r| matches!(r.action, HttpAction::Deny { .. }))
            .map(|r| r.line)
            .unwrap_or(p.line);
        cx.diags.error(
            line,
            format!(
                "лимит частоты на фронтенде с {} сайтами не переносится: в HAProxy счётчик общий для всех хостов, в UniProxy лимит задаётся на сайт",
                sites.len()
            ),
        );
        return Vec::new();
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
    for rule in front_rules {
        match &rule.action {
            HttpAction::Redirect { to, code, text } => match silent_dnf(&rule.cond, p, cx) {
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
            } => push_req(text, rule.line, native_redirect, cx),
            HttpAction::Deny { text } => {
                if !is_rate(rule, &p.acls) {
                    push_req(text, rule.line, native_redirect, cx);
                }
            }
            HttpAction::SetHeader { .. } | HttpAction::DelHeader { .. } => {}
        }
    }
    FrontRules { alts, http_request: site_req, http_response: site_resp }
}

fn use_alternatives(p: &Proxy, alts: &mut Vec<Alt>, cx: &mut Ctx<'_>) {

    for u in &p.uses {
        if let Some(dnf) = rule_dnf(&u.cond, p, cx) {
            alts.push(Alt {
                dnf,
                action: AltAction::Use(u.backend.clone()),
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
            if host_of(set).is_some_and(|h| h != host) {
                continue;
            }
            let matcher = matcher_of(set);
            let route = match &alt.action {
                AltAction::Redirect { to, code } => Some(Route {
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
                }),
                AltAction::Use(name) => {
                    proxy_route(p, name, alt.line, backends, front_headers, cx).map(|parts| {
                        if let Some(b) = backends.get(name.as_str())
                            && !used.iter().any(|u| std::ptr::eq(*u, *b))
                        {
                            used.push(*b);
                        }
                        Route {
                            matcher,
                            action: Action::Proxy(parts.proxy),
                            headers: parts.headers,
                            response_headers: HeaderRules::default(),
                            http_request: parts.req,
                            http_response: parts.resp,
                            http_after_response: Vec::new(),
                        }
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

fn check_front_native(front_rules: &[&HttpRule], used: &[&Proxy], cx: &mut Ctx<'_>) {

    // Нативные set-header/del-header фронтенда UniProxy применяет после всех правил, а HAProxy — до
    // правил бэкенда: правило бэкенда, которое трогает такой заголовок, даст другой результат.
    let front_native: Vec<&str> = front_rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
                Some(name.as_str())
            }
            _ => None,
        })
        .collect();
    for b in used {
        for r in b.http_rules.iter().filter(|r| !r.frontend) {
            if let HttpAction::Verbatim {
                text,
                response: false,
            }
            | HttpAction::Deny { text } = &r.action
                && let Some(h) = front_native.iter().find(|h| mentions(text, h))
            {
                cx.diags.error(
                    r.line,
                    format!("правило бэкенда трогает заголовок {h}, который задан set-header/del-header фронтенда: UniProxy применяет его после правил бэкенда, порядок не сохранить"),
                );
            }
        }
    }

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
        cx.diags.error(
            line,
            format!("бэкенд \"{name}\" в режиме tcp, фронтенд в режиме http: режимы не совпадают"),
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
    let enabled = enabled_servers(back);
    if enabled.is_empty() {
        cx.diags.error(
            back.line,
            format!("в бэкенде \"{name}\" нет включённых серверов"),
        );
        return None;
    }
    let backends_out = backend_list(&enabled, cx)?;
    let health = health_of(back, &enabled, false, cx)?;
    let timeouts = http_timeouts(front, back);
    if let Some((_, l)) = front.timeouts.get("client") {
        cx.diags.warn(
            *l,
            "timeout client не переносится в HTTP: у UniProxy нет таймаута неактивности клиента",
        );
    }
    if let Some((_, l)) = back.timeouts.get("server") {
        cx.diags.warn(
            *l,
            "timeout server переносится как полный таймаут запроса: приблизительно",
        );
    }
    if let Some((_, l)) = back.retries {
        cx.diags.warn(l, "retries для HTTP не переносится: повторы HTTP-запросов в UniProxy не настраиваются так же");
    }
    if let Some((_, l)) = front.maxconn {
        cx.diags.warn(
            l,
            "maxconn для HTTP-фронтенда не переносится: лимита соединений на HTTP-листенер нет",
        );
    }
    let balance = back
        .balance
        .as_ref()
        .map(|(b, _)| b.clone())
        .unwrap_or(Balance::RoundRobin);
    let hash = hash_of(back);
    let headers = headers_from(front_headers, &backend_header_rules(back));
    let back_rules: Vec<&HttpRule> = back.http_rules.iter().filter(|r| !r.frontend).collect();
    header_order(&back_rules, cx);
    let req = verbatim_texts(&back_rules, &back.acls, false);
    let resp = verbatim_texts(&back_rules, &back.acls, true);
    Some(Parts {
        proxy: ProxyOut {
            balance,
            hash,
            health,
            timeouts,
            backend_tls: backend_tls_of(&enabled, cx)?,
            ..ProxyOut::new(backends_out)
        },
        headers,
        req,
        resp,
    })
}

/// `hash-type` and `hash-balance-factor` of the backend. Without them the route keeps our default
/// (rendezvous); HAProxy's own default is map-based, so the keys of such a route map differently.
fn hash_of(back: &crate::interp::Proxy) -> uniproxy_config::model::HashConfig {
    let mut h = back.hash_type.as_ref().map(|(h, _)| *h).unwrap_or_default();
    if let Some((factor, _)) = back.hash_factor {
        h.balance_factor = factor;
    }
    h
}
