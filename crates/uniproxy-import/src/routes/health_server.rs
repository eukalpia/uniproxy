//! What HAProxy says about checks at each `server`: what all of them have in common goes to the
//! `health` of the route, the rest to the `check` of the server.

use std::time::Duration;

use uniproxy_config::model::{Address, Backend, CheckKind, HealthCheck, ServerCheck};

use crate::interp::{Check, Ctx, NamedRef, Proxy, RuleKind, Server};

/// HAProxy's `inter`, `rise` and `fall` when they are not given.
const INTER_MS: u64 = 2_000;
const RISE: u32 = 2;
const FALL: u32 = 3;

pub(super) fn is_checked(s: &Server) -> bool {
    s.params.check == Some(true)
}

/// The checks of the servers. `out` are the servers of the route, one for each of `servers`.
/// A server with a named check (`healthcheck NAME`) keeps all its values: its check is not the
/// route's, so nothing is moved to the route for it and the route's values do not reach it.
pub(super) fn share(route: &mut HealthCheck, back: &Proxy, servers: &[&Server], out: &mut [Backend], cx: &mut Ctx<'_>) -> Option<()> {
    for s in servers.iter().filter(|s| is_checked(s)) {
        let Some(named) = &s.params.named_check else { continue };
        let Some((_, check)) = &named.resolved else { continue };
        let m = &s.params.more;
        let own = [
            (check.port.is_some() && m.check_port.is_some(), "port"),
            (check.addr.is_some() && m.check_addr.is_some(), "addr"),
            (check.tls.is_some() && m.check_ssl.is_some(), "ssl"),
            (check.send_proxy.is_some() && m.check_send_proxy.is_some(), "send-proxy"),
            (check.sni.is_some() && m.check_sni.is_some(), "sni"),
        ];
        if let Some((_, key)) = own.iter().find(|(both, _)| *both) {
            cx.diags.error(
                s.line,
                format!(
                    "healthcheck \"{}\" (connect {key}) и check {key} у сервера \"{}\" заданы оба: в UniProxy побеждает значение сервера, а не connect",
                    named.section, s.name
                ),
            );
            return None;
        }
    }
    let mut each: Vec<ServerCheck> = servers.iter().map(|s| of_server(s, back)).collect();
    super::health_values::share(route, servers, &mut each, cx)?;
    let Some(first) = each.iter().find(|c| !c.off && c.base.is_none()).cloned() else {
        store(each, out);
        return Some(());
    };
    // These have a value in every route: that of the first server.
    let (every, timeout) = (first.every.unwrap_or(route.every), first.timeout.unwrap_or(route.timeout));
    let (rise, fall) = (first.rise.unwrap_or(route.rise), first.fall.unwrap_or(route.fall));
    (route.every, route.timeout, route.rise, route.fall) = (every, timeout, rise, fall);
    for c in each.iter_mut().filter(|c| c.base.is_none()) {
        c.every = c.every.filter(|v| *v != every);
        c.timeout = c.timeout.filter(|v| *v != timeout);
        c.rise = c.rise.filter(|v| *v != rise);
        c.fall = c.fall.filter(|v| *v != fall);
    }
    // And these may be missing, which a server cannot say when the route has them.
    route.fastinter = common(&mut each, |c| &mut c.fastinter);
    route.downinter = common(&mut each, |c| &mut c.downinter);
    route.port = common(&mut each, |c| &mut c.port);
    route.addr = common(&mut each, |c| &mut c.addr);
    route.tls = common(&mut each, |c| &mut c.tls);
    route.send_proxy = common(&mut each, |c| &mut c.send_proxy);
    route.socks4 = common(&mut each, |c| &mut c.socks4);
    route.sni = common(&mut each, |c| &mut c.sni);
    route.alpn = common(&mut each, |c| &mut c.alpn);
    store(each, out);
    Some(())
}

fn store(each: Vec<ServerCheck>, out: &mut [Backend]) {
    for (b, c) in out.iter_mut().zip(each) {
        b.check = (c != ServerCheck::default()).then_some(c);
    }
}

fn of_server(s: &Server, back: &Proxy) -> ServerCheck {
    if !is_checked(s) {
        return ServerCheck { off: true, ..ServerCheck::default() };
    }
    let (p, m) = (&s.params, &s.params.more);
    let every = p.inter.unwrap_or(INTER_MS);
    let limit = |name| back.timeouts.get(name).map(|(ms, _)| *ms);
    // The time of a program is `inter`, or `timeout connect` if that is shorter and there is a `timeout check`.
    let program = matches!(&back.check, Some(Check::Wire { kind: CheckKind::External { .. }, .. })) && s.params.named_check.is_none();
    let timeout = match program {
        true => limit("check").and(limit("connect")).map_or(every, |connect| connect.min(every)),
        false => limit("check").unwrap_or(every),
    };
    let (base, base_name) = match &s.params.named_check {
        Some(NamedRef { resolved: Some((name, check)), .. }) => (Some(Box::new(check.clone())), Some(name.clone())),
        _ => (None, None),
    };
    let of_time = ServerCheck {
        every: Some(Duration::from_millis(every)),
        timeout: Some(Duration::from_millis(timeout)),
        fastinter: m.fastinter.map(Duration::from_millis),
        downinter: m.downinter.map(Duration::from_millis),
        rise: Some(p.rise.unwrap_or(RISE)),
        fall: Some(p.fall.unwrap_or(FALL)),
        ..ServerCheck::default()
    };
    if program {
        // It connects by itself, wherever it likes: HAProxy tells it the address of the server alone.
        return of_time;
    }
    ServerCheck {
        off: false,
        base,
        base_name,
        port: m.check_port,
        addr: m.check_addr,
        tls: m.check_ssl,
        send_proxy: m.check_send_proxy,
        socks4: past_socks4(s, back),
        alpn: m.check_alpn.clone(),
        sni: m.check_sni.clone().or_else(|| own_name(s).filter(|_| m.no_check_sni_auto)),
        ..of_time
    }
}

/// Whether the checks of the server go past its SOCKS4 proxy: in HAProxy they do unless they are told
/// not to. A `connect` with options of its own says this itself, and for every server.
fn past_socks4(s: &Server, back: &Proxy) -> Option<bool> {
    let named = s.params.named_check.as_ref().and_then(|n| n.resolved.as_ref());
    let said = match named {
        Some((_, check)) => check.socks4.is_some(),
        None => back.checks.rules.iter().find_map(|r| match &r.kind {
            RuleKind::Connect(link, _) => Some(link.socks4.is_some()),
            _ => None,
        }) == Some(true),
    };
    let behind = s.params.socket.socks4.is_some();
    (behind && !said && !s.params.more.check_via_socks4).then_some(false)
}

/// The name in the address of the server; its IP address, which is not sent as SNI, if it has none.
fn own_name(s: &Server) -> Option<String> {
    match s.addr.as_ref().filter(|_| s.params.ssl == Some(true))? {
        Address::Name { host, .. } => Some(host.clone()),
        Address::Ip(addr) => Some(addr.ip().to_string()),
        Address::Any { .. } | Address::Unix(_) => None,
    }
}

/// The value that all checked servers of the route have; it is taken from them, for the route has
/// it then. Servers with a named check are not counted: they keep their own values.
fn common<T: PartialEq + Clone>(each: &mut [ServerCheck], field: impl Fn(&mut ServerCheck) -> &mut Option<T>) -> Option<T> {
    let mut checked = each.iter_mut().filter(|c| !c.off && c.base.is_none()).map(&field);
    let value = checked.next()?.clone()?;
    if !checked.all(|v| v.as_ref() == Some(&value)) {
        return None;
    }
    each.iter_mut().filter(|c| !c.off && c.base.is_none()).for_each(|c| *field(c) = None);
    Some(value)
}

/// Options of a check at a server that has none: HAProxy takes them and does nothing.
pub(super) fn warn_unchecked(servers: &[&Server], cx: &mut Ctx<'_>) {
    for s in servers.iter().filter(|s| !is_checked(s)) {
        let m = &s.params.more;
        let named = [
            ("port", m.check_port.is_some()),
            ("addr", m.check_addr.is_some()),
            ("check-ssl", m.check_ssl.is_some()),
            ("check-send-proxy", m.check_send_proxy.is_some()),
            ("check-via-socks4", m.check_via_socks4),
            ("check-sni", m.check_sni.is_some()),
            ("fastinter", m.fastinter.is_some()),
            ("downinter", m.downinter.is_some()),
            ("init-state", m.init_state.is_some()),
            ("healthcheck", s.params.named_check.is_some()),
            ("observe", m.observe.is_some()),
            ("error-limit", m.error_limit.is_some()),
            ("on-error", m.on_error.is_some()),
            ("agent-check", m.agent_check),
            ("check-proto", m.check_h2.is_some()),
            ("check-alpn", m.check_alpn.is_some()),
            ("check-reuse-pool", m.check_reuse),
        ];
        let named: Vec<&str> = named.iter().filter(|(_, given)| *given).map(|(name, _)| *name).collect();
        if !named.is_empty() {
            cx.diags.warn(s.line, format!("сервер \"{}\": {} не действует без check, как и в HAProxy", s.name, named.join(", ")));
        }
    }
}
