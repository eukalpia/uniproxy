//! The `limits` block of the output: connections, compression, the header timeout, header fields,
//! and what the global section of haproxy.cfg says about HTTP/2 and sockets.

use std::fmt::Write;
use std::time::Duration;

use uniproxy_config::model::{BandwidthDef, BandwidthWay, Congestion, SpreadConnections};

use super::{quote, size};
use crate::interp::quic::Http3Limits;
use crate::interp::{Side, Tune};
use crate::routes::Built;
use crate::time::format_ms;

/// `limits: {...}` with the keys that the file sets. `None` when it sets none of them.
pub(super) fn limits(built: &Built) -> Option<String> {
    let t = &built.tune;
    let time = |d: Option<Duration>| Some(quote(&format_ms(d?.as_millis() as u64)));
    let clients = &built.client_timeouts;
    let limits = block([
        ("max_connections", number(built.max_connections)),
        ("max_tls_connections", number(t.max_tls_connections)),
        ("peers_max_updates", number(t.peers_max_updates)),
        ("spread_checks", number(t.spread_checks)),
        ("max_spread_checks", time(t.max_spread_checks)),
        ("max_checks", number(t.max_checks)),
        ("streams_elasticity", number(t.streams_elasticity)),
        ("http10_payload", t.http10_payload.map(|on| on.to_string())),
        ("glitches_cpu", number(t.glitches_cpu)),
        ("max_connections_per_second", number(t.connections_per_second)),
        ("max_sessions_per_second", number(t.sessions_per_second)),
        ("max_tls_per_second", number(t.tls_per_second)),
        ("max_compressions", number(t.compression_memory.map(encoders_in))),
        ("max_pipes", number(t.pipes)),
        (
            "spread_connections",
            t.spread_connections.map(|how| match how {
                SpreadConnections::Load => "load".to_owned(),
                SpreadConnections::Even => "even".to_owned(),
                SpreadConnections::Off => "off".to_owned(),
            }),
        ),
        ("max_compression_rate", t.compression_rate.map(|kb| quote(&size(u64::from(kb) << 10)))),
        ("max_compression_cpu", number(t.compression_cpu)),
        ("header_timeout", time(clients.header)),
        ("keepalive_timeout", time(clients.keepalive)),
        ("handshake_timeout", time(clients.handshake)),
        ("max_header_fields", number(t.max_header_fields)),
        ("http2", http2(t)),
        ("http2_upstream", upstream(t)),
        ("http3", http3(&built.http3_limits)),
        ("sockets", block([("client", sockets(&t.client)), ("server", sockets(&t.server))])),
        (
            "vars",
            block([
                ("global", number(t.vars.global)),
                ("proc", number(t.vars.proc)),
                ("sess", number(t.vars.sess)),
                ("txn", number(t.vars.txn)),
                ("reqres", number(t.vars.reqres)),
                ("check", number(t.vars.check)),
                ("from_map_max", number(t.vars.from_map)),
            ]),
        ),
    ])?;
    Some(format!("limits: {limits}\n"))
}

fn http2(t: &Tune) -> Option<String> {
    block([
        ("enabled", t.h2.map(|on| on.to_string())),
        ("max_streams", number(t.client.streams.or(t.streams))),
        ("initial_window", bytes(t.client.window.or(t.window))),
        ("max_frame_size", bytes(t.max_frame_size)),
        ("header_table_size", bytes(t.header_table_size)),
        ("max_total_streams", number(t.max_total_streams)),
        ("glitches_threshold", number(t.client.glitches)),
        ("log_errors", t.h2_log_errors.clone()),
        ("connection_window", bytes(t.client.connection_window)),
        ("websocket", t.websocket.map(|on| on.to_string())),
    ])
}

fn upstream(t: &Tune) -> Option<String> {
    block([
        ("max_streams", number(t.server.streams.or(t.streams))),
        ("initial_window", bytes(t.server.window.or(t.window))),
        ("connection_window", bytes(t.server.connection_window)),
        ("glitches_threshold", number(t.server.glitches)),
        ("max_frame_size", bytes(t.max_frame_size)),
    ])
}

/// `limits.http3`: the QUIC settings of the global section and of the binds.
fn http3(h: &Http3Limits) -> Option<String> {
    let congestion = h.congestion.map(|c| {
        quote(match c {
            Congestion::Cubic => "cubic",
            Congestion::NewReno => "newreno",
            Congestion::Bbr => "bbr",
        })
    });
    block([
        ("max_streams", number(h.max_streams)),
        ("max_total_streams", number(h.max_total_streams)),
        ("glitches_threshold", number(h.glitches)),
        ("connection_window", bytes(h.connection_window)),
        ("stream_window", bytes(h.stream_window())),
        ("stateless_resets_per_second", number(h.stateless_resets)),
        ("send_window", bytes(h.send_window)),
        ("idle_timeout", h.idle_timeout.map(|d| quote(&format_ms(d.as_millis() as u64)))),
        ("congestion", congestion),
        ("retry_from", number(h.retry_from)),
        ("retry_from_total", number(h.retry_from_total)),
        ("send_memory", h.send_memory.map(|n| quote(&size(n)))),
        ("segmentation", h.segmentation.map(|on| on.to_string())),
    ])
}

fn sockets(s: &Side) -> Option<String> {
    block([("rcvbuf", bytes(s.rcvbuf)), ("sndbuf", bytes(s.sndbuf)), ("notsent_lowat", bytes(s.notsent_lowat))])
}

/// How many responses can be compressed at once in so many megabytes: each takes about 300 KiB.
fn encoders_in(megabytes: u32) -> u32 {
    (u64::from(megabytes) * 1024 / 300).clamp(1, 10_000_000) as u32
}

fn number(n: Option<u32>) -> Option<String> {
    n.map(|n| n.to_string())
}

fn bytes(n: Option<u32>) -> Option<String> {
    n.map(|n| quote(&size(u64::from(n))))
}

/// `{key: value, ...}` of the values that are there.
fn block<const N: usize>(entries: [(&str, Option<String>); N]) -> Option<String> {
    let set: Vec<String> = entries.into_iter().filter_map(|(key, value)| Some(format!("{key}: {}", value?))).collect();
    (!set.is_empty()).then(|| format!("{{{}}}", set.join(", ")))
}

/// `bandwidth`: the limits that the rules name.
pub(super) fn bandwidth(out: &mut String, limits: &[BandwidthDef]) {
    let _ = writeln!(out, "bandwidth:");
    for b in limits {
        let way = match b.way {
            BandwidthWay::Upload => "upload",
            BandwidthWay::Download => "download",
        };
        let period = match b.period.as_millis() as u64 {
            1_000 => "s".to_string(),
            60_000 => "m".to_string(),
            3_600_000 => "h".to_string(),
            other => format_ms(other),
        };
        let per = b.per.as_ref().map(|key| format!(", per: {}", quote(key))).unwrap_or_default();
        let min_size = match b.min_size {
            BandwidthDef::DEFAULT_MIN_SIZE => String::new(),
            n => format!(", min_size: {}", size(n.into())),
        };
        let _ = writeln!(out, "  {}: {{ {way}: {}/{period}{per}{min_size} }}", quote(&b.name), size(b.bytes));
    }
}

/// `set_vars:` with the global `set-var` and `set-var-fmt`, in order.
pub(super) fn set_vars(out: &mut String, vars: &[crate::interp::SetVar]) {
    use crate::interp::SetValue;
    out.push_str("set_vars:\n");
    for v in vars {
        let (key, text) = match &v.value {
            SetValue::Expr(text) => ("expr", text),
            SetValue::Fmt(text) => ("fmt", text),
        };
        let _ = writeln!(out, "  - {{ name: {}, {key}: {} }}", quote(&v.name), quote(text));
    }
}
