//! Route persistence, retries and pool: cookie, persist, use-server, retry-on, redispatch,
//! allbackups, prefer-last-server, fullconn, minconn and pool-* parameters.

use crate::interp::{Ctx, Proxy, Server};
use std::time::Duration;
use uniproxy_config::model::{Backend, CookiePersist, Proxy as ProxyOut, RetryOn, UseServer};

pub(super) fn apply_http(
    out: &mut ProxyOut,
    back: &Proxy,
    enabled: &[&Server],
    backends: &mut [Backend],
    cx: &mut Ctx<'_>,
) -> Option<()> {
    let ps = &back.persist;
    out.cookie = cookie_of(back, cx)?;
    out.persist = ps.persist.is_some();
    out.allbackups = ps.allbackups.is_some();
    out.abort_on_close = ps.abort_on_close.unwrap_or(true);
    out.prefer_last_server = ps.prefer_last.is_some();
    out.fullconn = ps.fullconn.map(|(n, _)| n as u32);
    out.max_keep_alive_queue = ps.max_ka_queue.and_then(|(n, _)| n);
    out.checkcache = ps.checkcache.is_some();
    out.retries = retries_of(back, cx)?;
    out.retry_on = ps.retry_on.as_ref().map_or_else(RetryOn::default, |(r, _)| r.clone());
    out.redispatch = redispatch_of(back);
    out.force_persist = ps.force.iter().map(|c| c.text.clone()).collect();
    out.ignore_persist = ps.ignore.iter().map(|c| c.text.clone()).collect();
    out.use_server = use_servers(back, enabled, backends, cx)?;
    out.stick = super::stick::lines(back, cx)?;
    pool(out, enabled, cx)?;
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

fn use_servers(back: &Proxy, enabled: &[&Server], backends: &mut [Backend], cx: &mut Ctx<'_>) -> Option<Vec<UseServer>> {
    let mut out = Vec::new();
    for u in &back.persist.use_server {
        let Some(idx) = enabled.iter().position(|s| s.name == u.server) else {
            cx.diags.error(u.line, format!("use-server: сервер \"{}\" не найден в бэкенде или отключён", u.server));
            return None;
        };
        backends[idx].name = Some(u.server.clone());
        out.push(UseServer { server: u.server.clone(), cond: u.cond.as_ref().map(|c| c.text.clone()) });
    }
    Some(out)
}

fn pool(out: &mut ProxyOut, enabled: &[&Server], cx: &mut Ctx<'_>) -> Option<()> {
    out.pool_max_conn = uniform(enabled, |s| s.params.more.pool_max_conn.flatten(), "pool-max-conn", cx)?;
    out.pool_purge_delay = uniform(enabled, |s| s.params.more.pool_purge_delay, "pool-purge-delay", cx)?.map(Duration::from_millis);
    Some(())
}

pub(super) fn uniform<T: PartialEq + Clone>(
    servers: &[&Server],
    get: impl Fn(&Server) -> T,
    what: &str,
    cx: &mut Ctx<'_>,
) -> Option<T> {
    let (head, tail) = servers.split_first()?;
    let first = get(head);
    for s in tail {
        if get(s) != first {
            cx.diags.error(s.line, format!("{what} у серверов бэкенда разный: UniProxy берёт одно значение на бэкенд"));
            return None;
        }
    }
    Some(first)
}

fn server_fields(backends: &mut [Backend], enabled: &[&Server], back: &Proxy, cx: &mut Ctx<'_>) -> Option<()> {
    let has_cookie = back.persist.cookie.is_some();
    for (b, s) in backends.iter_mut().zip(enabled) {
        if let Some(c) = &s.params.more.cookie {
            if has_cookie {
                b.cookie = Some(c.clone());
            } else {
                cx.diags.warn(s.line, format!("cookie сервера \"{}\" не действует: в бэкенде нет cookie", s.name));
            }
        }
        if let Some(m) = s.params.more.minconn {
            let fullconn = back.persist.fullconn.is_some();
            match (fullconn, b.max_connections) {
                (false, _) => cx.diags.warn(s.line, "minconn не действует без fullconn в бэкенде"),
                (true, None) => cx.diags.warn(s.line, "minconn не действует без maxconn у сервера"),
                (true, Some(max)) if m > max => {
                    cx.diags.error(s.line, format!("minconn {m} больше maxconn {max} сервера"));
                    return None;
                }
                (true, Some(_)) => b.minconn = Some(m),
            }
        }
    }
    Some(())
}

/// What a TCP backend does without. `option redispatch` needs no word: a TCP connection that fails
/// is always tried on another server.
pub(super) fn check_tcp(back: &Proxy, enabled: &[&Server], cx: &mut Ctx<'_>) -> bool {
    let ps = &back.persist;
    let mut ok = true;
    let refuse = |line: usize, what: &str, cx: &mut Ctx<'_>| cx.diags.error(line, format!("{what} не переносится в TCP: нет признаков клиента"));
    if let Some((_, line)) = &ps.cookie {
        cx.diags.warn(*line, "cookie в TCP не действует, как и в HAProxy");
    }
    if let Some(line) = ps.persist {
        cx.diags.warn(line, "option persist в TCP не действует: привязка идёт по cookie, которой в TCP нет");
    }
    if let Some(u) = ps.use_server.first() {
        refuse(u.line, "use-server", cx);
        ok = false;
    }
    for c in ps.force.iter().chain(&ps.ignore) {
        cx.diags.warn(c.line, "force-persist и ignore-persist в TCP не действуют: они касаются cookie, которой в TCP нет");
    }
    let backups = enabled.iter().filter(|s| s.params.backup.unwrap_or(false)).count();
    if let Some(line) = ps.allbackups.filter(|_| backups > 1) {
        refuse(line, "option allbackups", cx);
        ok = false;
    }
    if let Some((_, line)) = &ps.retry_on {
        cx.diags.warn(*line, "retry-on в TCP не переносится: повтор идёт при ошибке подключения");
    }
    if let Some(line) = ps.prefer_last {
        cx.diags.warn(line, "option prefer-last-server в TCP не переносится: клиенты не привязываются к серверу");
    }
    if let Some((_, line)) = ps.fullconn {
        cx.diags.warn(line, "fullconn в TCP не переносится: лимит соединений бэкенда задан max_connections");
    }
    ok
}
