//! Таймауты маршрутов: HTTP, TCP и `tarpit`.

use crate::interp::{Ctx, Mode, Proxy};
use std::time::Duration;
use uniproxy_config::model::{TcpTimeouts, Timeouts};

/// `timeout tarpit` of a proxy; HAProxy falls back to `timeout connect`.
pub(super) fn tarpit_of(p: &Proxy) -> Duration {
    ["tarpit", "connect"]
        .iter()
        .find_map(|k| p.timeouts.get(*k))
        .map_or(Timeouts::DEFAULT_TARPIT, |(ms, _)| Duration::from_millis(*ms))
}

/// `timeout http-request` of the HTTP frontends. There is one for all: a client has not said yet
/// which site it wants.
pub(super) fn header_timeout(proxies: &[Proxy], cx: &mut Ctx<'_>) -> Option<Duration> {
    let http = proxies.iter().filter(|p| p.mode == Mode::Http && !p.binds.is_empty());
    let mut all: Vec<(u64, usize)> = http.filter_map(|p| p.timeouts.get("http-request").copied()).collect();
    all.sort_unstable();
    let (least, _) = *all.first()?;
    if let Some((_, line)) = all.iter().find(|(ms, _)| *ms != least) {
        cx.diags.warn(*line, format!("timeout http-request у фронтендов разный, а в UniProxy он общий: взят меньший, {least} мс"));
    }
    Some(Duration::from_millis(least))
}

pub(super) fn http_timeouts(front: &Proxy, back: &Proxy) -> Timeouts {
    let ms = |m: &Proxy, k: &str| m.timeouts.get(k).map(|(v, _)| Duration::from_millis(*v));
    let ka = ms(front, "http-keep-alive").or_else(|| ms(back, "http-keep-alive"));
    let connect = ms(back, "connect").unwrap_or(Duration::from_secs(5));
    Timeouts {
        connect,
        request: ms(back, "server").unwrap_or(Duration::from_secs(30)),
        idle: ka.unwrap_or(Duration::from_secs(60)),
        // HAProxy: timeout queue defaults to timeout connect.
        queue: ms(back, "queue").unwrap_or(connect),
        tarpit: tarpit_of(back),
        tunnel: ms(back, "tunnel").or_else(|| ms(front, "tunnel")),
    }
}

pub(super) fn tcp_timeouts(p: &Proxy, back: &Proxy, cx: &mut Ctx<'_>) -> Option<TcpTimeouts> {
    let connect = back
        .timeouts
        .get("connect")
        .map(|(v, _)| Duration::from_millis(*v))
        .unwrap_or(Duration::from_secs(5));
    let client = p.timeouts.get("client");
    let server = back.timeouts.get("server");
    let idle = match (client, server) {
        (None, None) => Duration::from_secs(60),
        (Some((c, l)), None) => {
            cx.diags.warn(
                *l,
                "timeout client в TCP переносится как общий таймаут простоя: приблизительно",
            );
            Duration::from_millis(*c)
        }
        (None, Some((s, l))) => {
            cx.diags.warn(
                *l,
                "timeout server в TCP переносится как общий таймаут простоя: приблизительно",
            );
            Duration::from_millis(*s)
        }
        (Some((c, l)), Some((s, _))) => {
            cx.diags.warn(*l, "timeout client и server в TCP переносятся как один таймаут простоя (меньший): приблизительно");
            Duration::from_millis((*c).min(*s))
        }
    };
    let queue = back
        .timeouts
        .get("queue")
        .map(|(v, _)| Duration::from_millis(*v))
        .unwrap_or(connect);
    Some(TcpTimeouts {
        connect,
        idle,
        queue,
    })
}
