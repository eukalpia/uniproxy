//! TCP-фронтенд: по одному слушателю на bind, проверка `tcp-request` и выбор бэкенда.

use super::backend::{backend_list, backend_tls_of};
use super::default_target;
use super::health::health_of;
use super::persist::check_tcp;
use super::rules::{rule_text, select_acls};
use super::timeouts::tcp_timeouts;
use super::validate::check_auth;
use crate::extras::SRC_FILE;
use crate::interp::{CondSrc, Ctx, Mode, Proxy, Server};
use std::collections::{HashMap, HashSet};
use uniproxy_config::model::{Balance, NamedText, ProxyProtocol, RuleText, TcpListener, TcpLogging};
use uniproxy_acl::cond::AclSet;
use uniproxy_core::tcp_rules::TcpRules;

/// Разбор сообщения вида `haproxy.cfg:N: текст` или `haproxy.cfg:N, byte K: текст` в (строка, текст).
fn locate(msg: &str) -> (usize, String) {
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

fn tcp_front_checks(p: &Proxy, cx: &mut Ctx<'_>) -> bool {
    for r in p.http_rules.iter().filter(|r| !r.inherited) {
        cx.diags.error(
            r.line,
            "правила http-request и http-response в TCP-режиме не переносятся",
        );
    }
    if p.binds.is_empty() {
        cx.diags
            .warn(p.line, "TCP-фронтенд без bind: listener не создан");
        return false;
    }
    if let Some(b) = p.binds.iter().find(|b| b.ssl) {
        cx.diags.error(
            b.line,
            "ssl в TCP-режиме не поддерживается: TLS терминируется только для HTTP",
        );
        return false;
    }
    if let Some(b) = p.binds.iter().find(|b| b.extra.verify.is_some() || b.extra.ssl_min.is_some()) {
        cx.diags.error(b.line, "verify и ssl-min-ver в TCP-режиме не переносятся: TLS терминируется только для HTTP");
        return false;
    }
    true
}

fn tcp_rules_checked(p: &Proxy, lists: &HashSet<String>, cx: &mut Ctx<'_>) -> Option<(Vec<NamedText>, Vec<RuleText>)> {
    // tcp-request → `tcp.tcp_request`, ACL, которые на них ссылаются → `tcp.acls`. Проверка тем же
    // путём, что сервис: `TcpRules::compile`. Ошибки приходят строками `haproxy.cfg:N: ...`.
    let tcp_lines: Vec<RuleText> = p
        .tcp_rules
        .iter()
        .map(|r| rule_text(&r.text, r.line))
        .collect();
    let tcp_texts: Vec<&str> = tcp_lines.iter().map(|r| r.text.as_str()).collect();
    let tcp_acls = select_acls(&tcp_texts, &[&p.acls], cx);
    for a in &tcp_acls {
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    for r in &tcp_lines {
        check_auth(&r.text, r.line, lists, cx);
    }
    let mut set = AclSet::new();
    if let Some(dir) = cx.base_dir {
        set = set.with_base_dir(dir);
    }
    if let Err(msg) = TcpRules::compile(&tcp_acls, &tcp_lines, set) {
        for m in msg.lines() {
            let (line, text) = locate(m);
            cx.diags.error(line, text);
        }
        return None;
    }
    Some((tcp_acls, tcp_lines))
}

fn tcp_target(p: &Proxy, cx: &mut Ctx<'_>) -> Option<(String, usize)> {
    let mut target: Option<(String, usize)> = None;
    for u in &p.uses {
        match u.cond {
            CondSrc::Always => {
                if target.is_none() {
                    target = Some((u.backend.clone(), u.line));
                } else {
                    cx.diags.warn(u.line, "правило use_backend не используется: раньше сработает другое правило");
                }
            }
            _ => cx.diags.error(u.line, "условная маршрутизация в TCP не переносится: в TCP-потоке нет признаков для выбора бэкенда"),
        }
    }
    if target.is_none() {
        target = default_target(p);
    }
    let Some((name, line)) = target else {
        cx.diags.error(p.line, "TCP-фронтенд без бэкенда");
        return None;
    };
    Some((name, line))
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
    // Disabled servers stay, as in HTTP: they start in maintenance.
    let servers: Vec<&Server> = back.servers.iter().collect();
    if servers.is_empty() {
        cx.diags.error(back.line, format!("в бэкенде \"{name}\" нет серверов"));
        return None;
    }
    if let Some(s) = servers.iter().find(|s| s.params.maxqueue.unwrap_or(0) > 0) {
        cx.diags.warn(s.line, "maxqueue в TCP не переносится: у сервера нет закреплённых клиентов, которые ждали бы именно его");
    }
    Some((back, servers))
}

/// TCP-фронтенд: по одному listener-у на bind.
pub(super) fn tcp_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    lists: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<TcpListener> {
    if !tcp_front_checks(p, cx) {
        return Vec::new();
    }
    let Some((tcp_acls, tcp_lines)) = tcp_rules_checked(p, lists, cx) else {
        return Vec::new();
    };
    let Some((name, line)) = tcp_target(p, cx) else {
        return Vec::new();
    };
    let Some((back, servers)) = tcp_backend(backends, &name, line, cx) else {
        return Vec::new();
    };
    let Some(mut backends_out) = backend_list(&servers, cx) else {
        return Vec::new();
    };
    backends_out.iter_mut().for_each(|b| b.maxqueue = 0);
    let Some(health) = health_of(back, &servers, true, cx) else {
        return Vec::new();
    };
    let Some(balance) = tcp_balance(back, cx) else {
        return Vec::new();
    };
    let Some(send_proxy) = send_proxy_of(&servers, cx) else {
        return Vec::new();
    };
    let Some(timeouts) = tcp_timeouts(p, back, cx) else {
        return Vec::new();
    };
    let Some((max_connections, retries)) = tcp_limits(p, back, cx) else {
        return Vec::new();
    };

    let Some(tcp_tls) = backend_tls_of(&servers, cx) else {
        return Vec::new();
    };
    if !check_tcp(back, &servers, cx) {
        return Vec::new();
    }
    warn_tcp_pool(&servers, cx);
    p.binds
        .iter()
        .map(|b| TcpListener {
            listen: b.addr.clone(),
            backends: backends_out.clone(),
            balance: balance.clone(),
            health: health.clone(),
            timeouts: timeouts.clone(),
            backend_tls: tcp_tls.clone(),
            acls: Vec::new(),
            tcp_request: Vec::new(),
            accept_proxy: b.accept_proxy,
            send_proxy,
            max_connections,
            retries,
            listen_opts: b.extra.sock.clone(),
            server_keepalive: None,
            server_nolinger: false,
            source: None,
            server_tfo: false,
            logging: TcpLogging {
                on: p.logs.on,
                dontlog_normal: p.site.dontlog_normal.is_some(),
                dontlog_null: p.site.dontlog_null,
            },
        })
        .collect::<Vec<TcpListener>>()
        .into_iter()
        .map(|mut l| {
            l.acls = tcp_acls.clone();
            l.tcp_request = tcp_lines.clone();
            l
        })
        .collect()
}

fn tcp_limits(p: &Proxy, back: &Proxy, cx: &mut Ctx<'_>) -> Option<(u32, u32)> {
    let max_connections = match p.maxconn {
        None => 100_000,
        Some((n, _)) if (1..=10_000_000).contains(&n) => n as u32,
        Some((n, l)) => {
            cx.diags
                .error(l, format!("maxconn {n} вне диапазона 1..10000000"));
            return None;
        }
    };
    let retries = match back.retries {
        None => 3,
        Some((n, _)) if n <= 10 => n as u32,
        Some((n, l)) => {
            cx.diags
                .error(l, format!("retries {n} вне диапазона 0..10"));
            return None;
        }
    };
    Some((max_connections, retries))
}

fn tcp_balance(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Balance> {
    let Some((b, line)) = &back.balance else {
        return Some(Balance::RoundRobin);
    };
    match b {
        Balance::RoundRobin
        | Balance::LeastConn
        | Balance::Random
        | Balance::Source
        | Balance::First => Some(b.clone()),
        other => {
            let name = match other {
                Balance::Uri(_) => "uri".to_string(),
                Balance::Header(h) => format!("hdr({h})"),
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

fn send_proxy_of(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<ProxyProtocol> {
    let first = servers[0].params.send_proxy;
    for s in &servers[1..] {
        if s.params.send_proxy != first {
            cx.diags.error(s.line, "send-proxy задан не у всех серверов бэкенда: UniProxy отправляет один вариант на listener");
            return None;
        }
    }
    Some(first.unwrap_or(ProxyProtocol::Off))
}

/// Pool and minconn of servers are not carried to TCP: a warning, traffic does not change.
fn warn_tcp_pool(servers: &[&Server], cx: &mut Ctx<'_>) {
    for s in servers {
        let m = &s.params.more;
        if m.pool_max_conn.is_some() || m.pool_purge_delay.is_some() {
            cx.diags.warn(s.line, "pool-max-conn и pool-purge-delay в TCP не переносятся: пул соединений только у HTTP");
        }
        if m.minconn.is_some() {
            cx.diags.warn(s.line, "minconn в TCP не переносится: лимит соединений сервера задан maxconn");
        }
    }
}
