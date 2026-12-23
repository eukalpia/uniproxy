//! The `limits` block of the output: connections, the header timeout, header fields, and what
//! the global section of haproxy.cfg says about HTTP/2 and sockets.

use super::{quote, size};
use crate::interp::{Side, Tune};
use crate::routes::Built;
use crate::time::format_ms;

/// `limits: {...}` with the keys that the file sets. `None` when it sets none of them.
pub(super) fn limits(built: &Built) -> Option<String> {
    let t = &built.tune;
    let timeout = built.header_timeout.map(|d| quote(&format_ms(d.as_millis() as u64)));
    let limits = block([
        ("max_connections", number(built.max_connections)),
        ("header_timeout", timeout),
        ("max_header_fields", number(t.max_header_fields)),
        ("http2", http2(t)),
        ("http2_upstream", upstream(t)),
        ("sockets", block([("client", sockets(&t.client)), ("server", sockets(&t.server))])),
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
        ("connection_window", bytes(t.client.connection_window)),
    ])
}

fn upstream(t: &Tune) -> Option<String> {
    block([
        ("max_streams", number(t.server.streams.or(t.streams))),
        ("initial_window", bytes(t.server.window.or(t.window))),
        ("connection_window", bytes(t.server.connection_window)),
        ("glitches_threshold", number(t.server.glitches)),
    ])
}

fn sockets(s: &Side) -> Option<String> {
    block([("rcvbuf", bytes(s.rcvbuf)), ("sndbuf", bytes(s.sndbuf)), ("notsent_lowat", bytes(s.notsent_lowat))])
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
