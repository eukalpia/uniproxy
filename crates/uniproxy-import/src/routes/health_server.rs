//! What HAProxy says about checks at each `server`: what all of them have in common goes to the
//! `health` of the route, the rest to the `check` of the server.

use std::time::Duration;

use uniproxy_config::model::{Backend, HealthCheck, ServerCheck};

use crate::interp::{Ctx, Proxy, Server};

/// HAProxy's `inter`, `rise` and `fall` when they are not given.
const INTER_MS: u64 = 2_000;
const RISE: u32 = 2;
const FALL: u32 = 3;

pub(super) fn is_checked(s: &Server) -> bool {
    s.params.check == Some(true)
}

/// The checks of the servers. `out` are the servers of the route, one for each of `servers`.
pub(super) fn share(route: &mut HealthCheck, back: &Proxy, servers: &[&Server], out: &mut [Backend]) {
    let mut each: Vec<ServerCheck> = servers.iter().map(|s| of_server(s, back)).collect();
    let Some(first) = each.iter().find(|c| !c.off).cloned() else { return };
    // These have a value in every route: that of the first server.
    let (every, timeout) = (first.every.unwrap_or(route.every), first.timeout.unwrap_or(route.timeout));
    let (rise, fall) = (first.rise.unwrap_or(route.rise), first.fall.unwrap_or(route.fall));
    (route.every, route.timeout, route.rise, route.fall) = (every, timeout, rise, fall);
    for c in &mut each {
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
    route.sni = common(&mut each, |c| &mut c.sni);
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
    let timeout = back.timeouts.get("check").map_or(every, |(ms, _)| *ms);
    ServerCheck {
        off: false,
        base: None,
        port: m.check_port,
        addr: m.check_addr,
        tls: m.check_ssl,
        send_proxy: m.check_send_proxy,
        sni: m.check_sni.clone(),
        every: Some(Duration::from_millis(every)),
        timeout: Some(Duration::from_millis(timeout)),
        fastinter: m.fastinter.map(Duration::from_millis),
        downinter: m.downinter.map(Duration::from_millis),
        rise: Some(p.rise.unwrap_or(RISE)),
        fall: Some(p.fall.unwrap_or(FALL)),
    }
}

/// The value that all checked servers have; it is taken from them, for the route has it then.
fn common<T: PartialEq + Clone>(each: &mut [ServerCheck], field: impl Fn(&mut ServerCheck) -> &mut Option<T>) -> Option<T> {
    let mut checked = each.iter_mut().filter(|c| !c.off).map(&field);
    let value = checked.next()?.clone()?;
    if !checked.all(|v| v.as_ref() == Some(&value)) {
        return None;
    }
    each.iter_mut().for_each(|c| *field(c) = None);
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
            ("check-sni", m.check_sni.is_some()),
            ("fastinter", m.fastinter.is_some()),
            ("downinter", m.downinter.is_some()),
            ("init-state", m.init_state.is_some()),
        ];
        let named: Vec<&str> = named.iter().filter(|(_, given)| *given).map(|(name, _)| *name).collect();
        if !named.is_empty() {
            cx.diags.warn(s.line, format!("сервер \"{}\": {} не действует без check, как и в HAProxy", s.name, named.join(", ")));
        }
    }
}
