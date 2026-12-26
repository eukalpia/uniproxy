//! Таймауты маршрутов: HTTP, TCP и `tarpit`.

use crate::interp::{Ctx, Mode, Proxy};
use std::time::Duration;
use uniproxy_config::model::{TcpClientTimeouts, TcpTimeouts, Timeouts};

/// `timeout tarpit` of a proxy; HAProxy falls back to `timeout connect`.
pub(super) fn tarpit_of(p: &Proxy) -> Duration {
    ["tarpit", "connect"]
        .iter()
        .find_map(|k| p.timeouts.get(*k))
        .map_or(Timeouts::DEFAULT_TARPIT, |(ms, _)| Duration::from_millis(*ms))
}

/// The timeouts of clients that have not said yet which site they want: one of each for all HTTP
/// frontends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientTimeouts {
    /// `timeout http-request`
    pub header: Option<Duration>,
    /// `timeout http-keep-alive`; without it HAProxy takes the other two.
    pub keepalive: Option<Duration>,
    /// `timeout client-hs`
    pub handshake: Option<Duration>,
}

pub(super) fn of_clients(proxies: &[Proxy], cx: &mut Ctx<'_>) -> ClientTimeouts {
    ClientTimeouts {
        header: common(proxies, &["http-request"], true, false, cx),
        keepalive: common(proxies, &["http-keep-alive", "http-request", "client"], true, false, cx),
        handshake: common(proxies, &["client-hs"], false, true, cx),
    }
}

/// The timeout that each section has by the first of `names` that it sets. Where they differ, the
/// shortest one is chosen. `include_http_backends` also checks HTTP backends (`timeout http-request`
/// and `http-keep-alive`), and `include_tcp` includes TCP frontends (`timeout client-hs`).
fn common(
    proxies: &[Proxy],
    names: &[&str],
    include_http_backends: bool,
    include_tcp: bool,
    cx: &mut Ctx<'_>,
) -> Option<Duration> {
    let relevant = proxies.iter().filter(|p| {
        if p.mode == Mode::Http {
            !p.binds.is_empty() || (include_http_backends && p.is_backend())
        } else {
            include_tcp && !p.binds.is_empty()
        }
    });
    let mut all: Vec<(u64, usize)> = relevant
        .filter_map(|p| {
            // For HTTP backends, only consider explicitly set `http-request` / `http-keep-alive`
            // (skip the `client` fallback on pure backends).
            let keys = if p.mode == Mode::Http && p.binds.is_empty() {
                &names[..names.len().min(2)]
            } else {
                names
            };
            keys.iter().find_map(|n| p.timeouts.get(*n)).copied()
        })
        .collect();
    all.sort_unstable();
    let (least, _) = *all.first()?;
    if let Some((_, line)) = all.iter().find(|(ms, _)| *ms != least) {
        cx.diags.warn(*line, format!("timeout {} у фронтендов разный, а в UniProxy он общий: взят меньший, {least} мс", names[0]));
    }
    Some(Duration::from_millis(least))
}

fn ms(p: &Proxy, name: &str) -> Option<Duration> {
    p.timeouts.get(name).map(|(v, _)| Duration::from_millis(*v))
}

pub(super) fn http_timeouts(front: &Proxy, back: &Proxy) -> Timeouts {
    let own = Timeouts::default();
    let connect = ms(back, "connect").unwrap_or(own.connect);
    let server = ms(back, "server");
    Timeouts {
        connect,
        request: server.unwrap_or(own.request),
        idle: server.unwrap_or(own.idle),
        client: ms(front, "client"),
        // HAProxy: timeout queue defaults to timeout connect.
        queue: ms(back, "queue").unwrap_or(connect),
        tarpit: tarpit_of(back),
        tunnel: ms(back, "tunnel").or_else(|| ms(front, "tunnel")),
        client_fin: ms(front, "client-fin"),
        server_fin: ms(back, "server-fin"),
        client_independent: front.persist.independent,
        server_independent: back.persist.independent,
    }
}

/// All of a TCP connection is a tunnel: `timeout tunnel` replaces the other two. The client side
/// gets its limit written out, as HAProxy counts it: the tunnel, else `client`, else the server's.
pub(super) fn tcp_timeouts(front: &Proxy, back: &Proxy) -> (TcpTimeouts, TcpClientTimeouts) {
    let connect = ms(back, "connect").unwrap_or(Duration::from_secs(5));
    let tunnel = ms(back, "tunnel").or_else(|| ms(front, "tunnel"));
    let client = ms(front, "client");
    let pool = TcpTimeouts {
        connect,
        idle: tunnel.or_else(|| ms(back, "server")).or(client).unwrap_or(Duration::from_secs(60)),
        server_fin: ms(back, "server-fin"),
        server_independent: back.persist.independent,
        queue: ms(back, "queue").unwrap_or(connect),
    };
    let client_idle = tunnel.or(client).or_else(|| ms(back, "server")).unwrap_or(Duration::from_secs(60));
    let listener = TcpClientTimeouts { idle: client_idle, client: Some(client_idle), client_fin: ms(front, "client-fin"), client_independent: front.persist.independent };
    (pool, listener)
}
