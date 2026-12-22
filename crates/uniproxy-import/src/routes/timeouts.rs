//! Таймауты маршрутов: HTTP, TCP и `tarpit`.

use crate::interp::{Ctx, Proxy};
use std::time::Duration;
use uniproxy_config::model::{TcpTimeouts, Timeouts};

/// `timeout tarpit` of a proxy; HAProxy falls back to `timeout connect`.
pub(super) fn tarpit_of(p: &Proxy) -> Duration {
    ["tarpit", "connect"]
        .iter()
        .find_map(|k| p.timeouts.get(*k))
        .map_or(Timeouts::DEFAULT_TARPIT, |(ms, _)| Duration::from_millis(*ms))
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
