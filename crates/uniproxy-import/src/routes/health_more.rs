//! Health checks beyond the base check: the ules of http-check and tcp-check. The values that
//! servers may have of their own are in `health_values`. The first connection of a check is the
//! keys of the check; each later one is an item of `then`.
use super::health_chain::{self, Link};
use crate::interp::{Check, CheckExtra, Ctx, Proxy, RuleKind, Server};
use uniproxy_config::model::LinkConnect;
use uniproxy_config::model::{Address, CheckKind, CheckLink, HealthCheck};

pub(super) fn apply(mut base: HealthCheck, back: &Proxy, servers: &[&Server], cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    if !base.enabled {
        return off_or_error(base, servers, cx);
    }
    rules(&mut base, back, servers, cx);
    unix_servers(&base, servers, cx);
    Some(base)
}

/// Nothing is "next to" a unix socket: a check that goes elsewhere has to know both the address and the port.
fn unix_servers(route: &HealthCheck, servers: &[&Server], cx: &mut Ctx<'_>) {
    for s in servers.iter().filter(|s| super::health_server::is_checked(s) && matches!(s.addr, Some(Address::Unix(_)))) {
        let (p, m) = (&s.params, &s.params.more);
        let base = p.named_check.as_ref().and_then(|n| n.resolved.as_ref()).map_or(route, |(_, check)| check);
        if m.check_port.or(base.port).is_some() != m.check_addr.or(base.addr).is_some() {
            cx.diags.error(s.line, format!("проверка сервера \"{}\", который слушает unix-сокет, в другом месте: нужны и addr, и port", s.name));
        }
    }
}

/// The rules of the check of a proxy (its `http-check` and `tcp-check` lines), for the kind of
/// check that it has. Shared by a backend and a `healthcheck` section.
pub(super) fn rules(base: &mut HealthCheck, back: &Proxy, servers: &[&Server], cx: &mut Ctx<'_>) {
    let checks = &back.checks;
    base.log_checks = checks.log_checks.is_some();
    if base.kind == CheckKind::Http {
        base.send_state = checks.send_state.is_some();
        base.disable_on_404 = checks.disable_on_404.is_some();
        let links = health_chain::http(&checks.rules, cx);
        set_links(base, links, servers, cx);
    } else if let Some(line) = first_http_check(checks) {
        cx.diags.warn(line, "http-check без option httpchk не действует, как и в HAProxy");
    }
    if matches!(back.check, Some(Check::Tcp { .. })) {
        let links = health_chain::tcp(&checks.rules);
        set_links(base, links, servers, cx);
    } else if let Some(line) = first_tcp_step(checks) {
        cx.diags.warn(line, "правила tcp-check без option tcp-check не переносятся: проверка только соединением");
    }
    if let Some(Check::Http { line, .. }) = &back.check
        && std::iter::once(&*base).chain(base.then.iter().map(|l| &l.probe)).any(|p| p.path.as_deref() == Some("*") && p.method != "OPTIONS")
    {
        cx.diags.error(*line, "проверка с URI * бывает только методом OPTIONS");
    }
}

/// The first connection of a check goes into the keys of `base`, the others into `then`.
fn set_links(base: &mut HealthCheck, links: Vec<Link>, servers: &[&Server], cx: &mut Ctx<'_>) {
    let kind = base.kind.clone();
    let mut links = links.into_iter();
    let Some(first) = links.next() else { return };
    let c = &first.connect;
    server_conflict(c, first.line, servers, cx);
    if let Some(port) = c.port {
        base.port = Some(port);
    }
    if let Some(addr) = c.addr {
        base.addr = Some(addr);
    }
    if let Some(tls) = c.tls {
        base.tls = Some(tls);
    }
    if let Some(sni) = &c.sni {
        base.sni = Some(sni.clone());
    }
    if let Some(send_proxy) = c.send_proxy {
        base.send_proxy = Some(send_proxy);
    }
    if let Some(socks4) = c.socks4 {
        base.socks4 = Some(socks4);
    }
    base.port_expr = c.port_expr.clone();
    if c.alpn.is_some() {
        base.alpn = c.alpn.clone();
    }
    if let Some(h2) = first.h2 {
        base.h2 = h2;
    }
    base.comment = c.comment.clone();
    if let Some(request) = &first.request {
        set_request(base, request);
    }
    base.expect = first.expects.clone();
    base.vars = first.vars.clone();
    base.tcp_steps = first.steps.clone();
    base.then = links.map(|link| check_link(&kind, &link)).collect();
    base.reuse &= base.then.is_empty();
}

/// A server's own `check port|addr|ssl|send-proxy|sni` is kept with the server and wins over the
/// route's keys, so a connect that sets the same would be ignored for that server. Refused instead.
fn server_conflict(c: &LinkConnect, line: usize, servers: &[&Server], cx: &mut Ctx<'_>) {
    for s in servers.iter().filter(|s| super::health_server::is_checked(s)) {
        let m = &s.params.more;
        let own = [
            ((c.port.is_some() || c.port_expr.is_some()) && m.check_port.is_some(), "port"),
            (c.addr.is_some() && m.check_addr.is_some(), "addr"),
            (c.tls.is_some() && m.check_ssl.is_some(), "ssl"),
            (c.send_proxy.is_some() && m.check_send_proxy.is_some(), "send-proxy"),
            (c.sni.is_some() && m.check_sni.is_some(), "sni"),
            (c.alpn.is_some() && m.check_alpn.is_some(), "alpn"),
        ];
        if let Some((_, key)) = own.iter().find(|(both, _)| *both) {
            cx.diags.error(line, format!("connect {key} и check {key} у сервера \"{}\" заданы оба: в UniProxy побеждает значение сервера, а не connect", s.name));
            return;
        }
    }
}

/// The request of the check's first connection: its path or log-format path, method, host,
/// headers and body.
fn set_request(base: &mut HealthCheck, r: &crate::interp::Request) {
    base.path = Some(r.uri.clone().unwrap_or_else(|| "/".to_string()));
    base.path_fmt = r.uri_fmt.clone();
    base.method = r.method.clone().unwrap_or_else(|| "OPTIONS".to_string());
    // HAProxy sends no Host unless `host` is set, and HTTP/1.0 unless `ver` says otherwise.
    base.host = Some(r.host.clone().unwrap_or_default());
    base.headers = r.headers.iter().map(|(n, v)| (n.clone(), v.clone())).collect();
    base.body = r.body.clone();
    base.version = Some(r.version.clone().unwrap_or_else(|| "HTTP/1.0".to_string()));
    base.send_comment = r.comment.clone();
}

/// One later connection: what it connects with, and what it does there.
fn check_link(kind: &CheckKind, link: &Link) -> CheckLink {
    let mut probe = HealthCheck { path: None, kind: kind.clone(), ..HealthCheck::default() };
    if let Some(r) = &link.request {
        probe.path = r.uri.clone().or_else(|| r.uri_fmt.is_none().then(|| "/".to_string()));
        probe.path_fmt = r.uri_fmt.clone();
        probe.method = r.method.clone().unwrap_or_else(|| "OPTIONS".to_string());
        probe.host = Some(r.host.clone().unwrap_or_default());
        probe.version = Some(r.version.clone().unwrap_or_else(|| "HTTP/1.0".to_string()));
        probe.headers = r.headers.clone();
        probe.body = r.body.clone();
        probe.send_comment = r.comment.clone();
    }
    probe.expect = link.expects.clone();
    probe.vars = link.vars.clone();
    probe.tcp_steps = link.steps.clone();
    probe.h2 = link.h2.unwrap_or(false);
    CheckLink { connect: link.connect.clone(), probe }
}

fn off_or_error(base: HealthCheck, servers: &[&Server], cx: &mut Ctx<'_>) -> Option<HealthCheck> {
    for s in servers {
        let m = &s.params.more;
        if m.observe.is_some() || m.agent_check || m.error_limit.is_some() || m.on_error.is_some() {
            cx.diags.error(s.line, format!("сервер \"{}\": observe, agent-check, error-limit и on-error переносятся только вместе с check", s.name));
            return None;
        }
    }
    Some(base)
}

fn first_http_check(c: &CheckExtra) -> Option<usize> {
    c.rules
        .iter()
        .filter(|i| i.http && !matches!(i.kind, RuleKind::Connect(..)))
        .map(|i| i.line)
        .chain(c.send_state)
        .chain(c.disable_on_404)
        .min()
}

fn first_tcp_step(c: &CheckExtra) -> Option<usize> {
    c.rules.iter().filter(|i| !i.http && matches!(i.kind, RuleKind::Tcp(_) | RuleKind::Var(_))).map(|i| i.line).min()
}
