//! Route persistence, retries and pool: cookie, persist, use-server, retry-on, redispatch,
//! allbackups, prefer-last-server, fullconn, minconn and pool-* parameters.

use crate::interp::{Ctx, Proxy, Server};
use std::time::Duration;
use uniproxy_config::model::{Backend, CookiePersist, Proxy as ProxyOut, RetryOn, ServerCookie, UseServer};

pub(super) fn apply_http(
    out: &mut ProxyOut,
    front: &Proxy,
    back: &Proxy,
    enabled: &[&Server],
    backends: &mut [Backend],
    cx: &mut Ctx<'_>,
) -> Option<()> {
    let ps = &back.persist;
    if let Some((_, line)) = &ps.rdp_cookie {
        cx.diags.error(*line, "persist rdp-cookie только в tcp: в HTTP нет RDP-cookie");
        return None;
    }
    out.cookie = cookie_of(back, cx)?;
    out.persist = ps.persist.is_some();
    out.allbackups = ps.allbackups.is_some();
    out.abort_on_close = ps.abort_on_close.unwrap_or(true);
    out.prefer_last_server = ps.prefer_last.is_some();
    out.fullconn = ps.fullconn.map(|(n, _)| n as u32);
    out.max_keep_alive_queue = ps.max_ka_queue.and_then(|(n, _)| n);
    out.server_state = crate::server_state::pool_state(back, cx)?;
    out.checkcache = ps.checkcache.is_some() || front.persist.checkcache.is_some();
    out.retries = retries_of(back, cx)?;
    out.retry_on = ps.retry_on.as_ref().map_or_else(RetryOn::default, |(r, _)| r.clone());
    out.redispatch = redispatch_of(back);
    out.force_persist = ps.force.iter().map(|c| c.text.clone()).collect();
    out.ignore_persist = ps.ignore.iter().map(|c| c.text.clone()).collect();
    out.use_server = use_servers(back, enabled, backends, cx)?;
    out.stick = super::stick::lines(back, cx)?;
    pool(out, enabled, backends);
    server_fields(backends, enabled, back, cx)?;
    Some(())
}

fn retries_of(back: &Proxy, cx: &mut Ctx<'_>) -> Option<u32> {
    match back.retries {
        None => Some(3),
        Some((n, _)) if n <= 10 => Some(n as u32),
        Some((n, line)) => {
            cx.diags.error(line, format!("retries {n} вне диапазона 0..10"));
            None
        }
    }
}

fn cookie_of(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Option<CookiePersist>> {
    let ps = &back.persist;
    let Some((c, _)) = &ps.cookie else {
        if let Some((_, kline)) = &ps.cookie_key {
            cx.diags.warn(*kline, "dynamic-cookie-key без cookie не используется");
        }
        return Some(None);
    };
    let mut c = c.clone();
    match (&ps.cookie_dynamic, &ps.cookie_key) {
        (Some(dline), None) => {
            cx.diags.error(*dline, "cookie dynamic требует dynamic-cookie-key");
            return None;
        }
        (Some(_), Some((key, _))) => c.dynamic_cookie_key = Some(key.clone()),
        (None, Some((_, kline))) => {
            cx.diags.warn(*kline, "dynamic-cookie-key без cookie dynamic не используется");
        }
        (None, None) => {}
    }
    Some(Some(c))
}

fn redispatch_of(back: &Proxy) -> Option<i32> {
    back.persist.redispatch.and_then(|(v, _)| v)
}

/// What a TCP listener takes from the persistence of its backend: `use-server`, `force-persist`,
/// `option persist` and `option redispatch` (the rules of HTTP, read on the connection).
pub(super) struct ListenerPins {
    pub use_server: Vec<UseServer>,
    pub force_persist: Vec<String>,
    pub persist: bool,
    pub redispatch: Option<i32>,
}

pub(super) fn tcp_pins(back: &Proxy, enabled: &[&Server], backends: &mut [Backend], cx: &mut Ctx<'_>) -> Option<ListenerPins> {
    Some(ListenerPins {
        use_server: use_servers(back, enabled, backends, cx)?,
        force_persist: back.persist.force.iter().map(|c| c.text.clone()).collect(),
        persist: back.persist.persist.is_some(),
        redispatch: redispatch_of(back),
    })
}

fn use_servers(back: &Proxy, enabled: &[&Server], backends: &mut [Backend], cx: &mut Ctx<'_>) -> Option<Vec<UseServer>> {
    let mut out = Vec::new();
    for u in &back.persist.use_server {
        if u.server.contains('%') {
            // Any of them may be meant.
            for (server, out) in enabled.iter().zip(backends.iter_mut()) {
                out.name = Some(server.name.clone());
            }
            out.push(UseServer { server: u.server.clone(), cond: u.cond.as_ref().map(|c| c.text.clone()) });
            continue;
        }
        let Some(idx) = enabled.iter().position(|s| s.name == u.server) else {
            cx.diags.error(u.line, format!("use-server: сервер \"{}\" не найден в бэкенде или отключён", u.server));
            return None;
        };
        backends[idx].name = Some(u.server.clone());
        out.push(UseServer { server: u.server.clone(), cond: u.cond.as_ref().map(|c| c.text.clone()) });
    }
    Some(out)
}

/// What all servers say alike is written once, for the route.
fn pool(out: &mut ProxyOut, enabled: &[&Server], backends: &mut [Backend]) {
    // A delay of 0 is HAProxy's other way to say that none is kept.
    let none = |s: &Server| s.params.more.pool_purge_delay == Some(0);
    let most = |s: &Server| if none(s) { Some(Some(0)) } else { s.params.more.pool_max_conn };
    let age = |s: &Server| s.params.more.pool_purge_delay.filter(|_| !none(s)).map(Duration::from_millis);
    match alike(enabled, |s| most(s).flatten()) {
        Some(all) => out.pool_max_conn = all,
        None => backends.iter_mut().zip(enabled).for_each(|(b, s)| b.pool_max_conn = most(s)),
    }
    match alike(enabled, age) {
        Some(all) => out.pool_purge_delay = all,
        None => backends.iter_mut().zip(enabled).for_each(|(b, s)| b.pool_purge_delay = age(s)),
    }
}

/// What `get` gives for each of `servers`, if that is the same.
fn alike<T: PartialEq>(servers: &[&Server], get: impl Fn(&Server) -> T) -> Option<T> {
    let (head, tail) = servers.split_first()?;
    let first = get(head);
    tail.iter().all(|s| get(s) == first).then_some(first)
}

fn server_fields(backends: &mut [Backend], enabled: &[&Server], back: &Proxy, cx: &mut Ctx<'_>) -> Option<()> {
    let has_cookie = back.persist.cookie.is_some();
    // HAProxy's server without `cookie` has none, unless the route's cookies are dynamic.
    let plain = has_cookie && back.persist.cookie_dynamic.is_none();
    for (b, s) in backends.iter_mut().zip(enabled) {
        match &s.params.more.cookie {
            Some(c) if has_cookie => b.cookie = ServerCookie::Named(c.clone()),
            Some(_) => cx.diags.warn(s.line, format!("cookie сервера \"{}\" не действует: в бэкенде нет cookie", s.name)),
            None if plain => b.cookie = ServerCookie::Off,
            None => {}
        }
    }
    minconns(backends, enabled);
    Some(())
}

/// `minconn` of each server: the limit ramps from it to `maxconn` with the load of the backend
/// (HAProxy's `fullconn`, which is the configured one or else the automatic value).
pub(super) fn minconns(backends: &mut [Backend], enabled: &[&Server]) {
    for (b, s) in backends.iter_mut().zip(enabled) {
        if let Some(m) = s.params.more.minconn.filter(|&m| m > 0) {
            match b.max_connections {
                // Without a `maxconn` above it `minconn` is the limit itself, as in HAProxy.
                None => b.max_connections = Some(m),
                Some(max) if m >= max => b.max_connections = Some(m),
                Some(_) => b.minconn = Some(m),
            }
        }
    }
}

/// What a TCP backend does without. `option redispatch` needs no word: a TCP connection that fails
/// is always tried on another server.
pub(super) fn check_tcp(back: &Proxy, cx: &mut Ctx<'_>) {
    let ps = &back.persist;
    if let Some((_, line)) = &ps.cookie {
        cx.diags.warn(*line, "cookie в TCP не действует, как и в HAProxy");
    }
    for c in &ps.ignore {
        cx.diags.warn(c.line, "ignore-persist в TCP не действует: он касается только cookie, которой в TCP нет");
    }
    if let Some((_, line)) = &ps.retry_on {
        cx.diags.warn(*line, "retry-on в TCP не переносится: повтор идёт при ошибке подключения");
    }
    if let Some(line) = ps.prefer_last {
        cx.diags.warn(line, "option prefer-last-server в TCP не переносится: клиенты не привязываются к серверу");
    }
}
