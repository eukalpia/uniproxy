//! `listen.http3` и `limits.http3`.

use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

use super::http2::{count, flag, optional_count, size};
use super::listen::{Listener, Web, decode_listen_addr};
use super::listen_opts::{Role, decode_listen_options};
use super::util::{fields, get, typed};

const LISTEN_KEYS: &[&str] = &["address", "interface", "v4v6", "v6only", "transparent", "advertise", "early_data"];
const KEYS: &[&str] = &[
    "max_streams",
    "max_total_streams",
    "stream_window",
    "connection_window",
    "send_window",
    "idle_timeout",
    "congestion",
    "retry_from",
    "retry_from_total",
    "send_memory",
    "max_handshakes",
    "max_resets_per_second",
    "stateless_resets_per_second",
    "glitches_threshold",
    "migration",
    "segmentation",
    "websocket",
];

/// `listen.http3: off`, `on` (адрес `listen.https`), адрес или блок с параметрами. `None`: HTTP/3
/// выключен, или об ошибке уже сказано.
pub(super) fn decode_listen_http3(d: &mut Diags, node: &Node, https: &Web, of_https: &ListenOptions) -> Option<(Http3Listen, Pos)> {
    let (word, entries) = match &node.kind {
        Kind::Scalar { text, .. } => (text.as_str(), None),
        _ => ("on", Some(fields(d, node, LISTEN_KEYS)?)),
    };
    if word == "off" {
        return None;
    }
    let https = match https {
        Web::On(l) => &l.addr,
        Web::Off => {
            d.err(node.pos, "HTTP/3 работает рядом с HTTPS, а listen.https выключен", None);
            return None;
        }
        Web::Bad => return None,
    };
    let given = match entries {
        None if word != "on" => Some(node),
        None => None,
        Some(entries) => get(entries, "address").map(|e| &e.value),
    };
    let address = match given {
        Some(node) => decode_listen_addr(d, node)?,
        None => https.clone(),
    };
    if let Address::Unix(_) = address {
        let hint = "например: http3: \":443\"";
        d.err(given.unwrap_or(node).pos, "HTTP/3 принимают по UDP: нужен адрес :порт или IP:порт", Some(hint.into()));
        return None;
    }
    let own = match entries {
        Some(entries) => decode_listen_options(d, entries, Role::Web)?,
        None => ListenOptions::default(),
    };
    // Тот же адрес — значит и та же сеть, что у HTTPS, если не сказано другое.
    let same = if given.is_none() { of_https.clone() } else { ListenOptions::default() };
    let is_set = |key| entries.is_some_and(|e| get(e, key).is_some());
    let about_family = is_set("v4v6") || is_set("v6only");
    let opts = ListenOptions {
        interface: own.interface.or(same.interface),
        v4v6: if about_family { own.v4v6 } else { same.v4v6 },
        v6only: if about_family { own.v6only } else { same.v6only },
        transparent: if is_set("transparent") { own.transparent } else { same.transparent },
        ..ListenOptions::default()
    };
    let advertise = match entries.and_then(|e| get(e, "advertise")) {
        Some(e) => typed(d, &e.value, parse_advertise)?,
        None => Advertise::Own,
    };
    Some((Http3Listen { address, opts, advertise, early_data: own.early_data }, given.unwrap_or(node).pos))
}

/// Для проверки, не занят ли порт: UDP и TCP друг другу не мешают.
pub(super) fn listener((l, pos): &(Http3Listen, Pos)) -> (Listener, Pos) {
    (Listener { addr: l.address.clone(), pos: Some(*pos), default_label: None }, *pos)
}

fn parse_advertise(s: &str) -> Result<Advertise, ValueError> {
    match s {
        "on" => Ok(Advertise::Own),
        "off" => Ok(Advertise::Off),
        port => value::parse_count_in(port, "advertise", 1, 65535)
            .map(|p| Advertise::Port(p as u16))
            .map_err(|_| ValueError { message: format!("advertise: ожидалось on, off или порт: \"{s}\""), hint: None }),
    }
}

/// `limits.http3: { max_streams, stream_window, ... }`.
pub(super) fn decode_http3(d: &mut Diags, node: &Node) -> Option<Http3> {
    let entries = fields(d, node, KEYS)?;
    let base = Http3::default();
    let mut ok = true;
    let idle_timeout = parsed(d, entries, "idle_timeout", parse_idle, base.idle_timeout, &mut ok);
    let congestion = parsed(d, entries, "congestion", parse_congestion, base.congestion, &mut ok);
    let http3 = Http3 {
        idle_timeout,
        congestion,
        max_streams: count(d, entries, "max_streams", 1, 10_000, base.max_streams, &mut ok),
        max_total_streams: optional_count(d, entries, "max_total_streams", 1, 10_000_000, &mut ok),
        stream_window: size(d, entries, "stream_window", 64 << 10, 4 << 20, base.stream_window, &mut ok),
        connection_window: size(d, entries, "connection_window", 64 << 10, 16 << 20, base.connection_window, &mut ok),
        send_window: size(d, entries, "send_window", 64 << 10, 16 << 20, base.send_window, &mut ok),
        retry_from: count(d, entries, "retry_from", 0, 100_000, base.retry_from, &mut ok),
        retry_from_total: optional_count(d, entries, "retry_from_total", 0, 1_000_000, &mut ok),
        send_memory: match get(entries, "send_memory") {
            Some(e) => {
                let size = typed(d, &e.value, parse_memory);
                ok &= size.is_some();
                size
            }
            None => None,
        },
        max_handshakes: count(d, entries, "max_handshakes", 1, 100_000, base.max_handshakes, &mut ok),
        max_resets_per_second: count(d, entries, "max_resets_per_second", 1, 1000, base.max_resets_per_second, &mut ok),
        stateless_resets_per_second: optional_count(d, entries, "stateless_resets_per_second", 1, 1_000_000, &mut ok),
        glitches_threshold: count(d, entries, "glitches_threshold", 1, 100_000, base.glitches_threshold, &mut ok),
        migration: flag(d, entries, "migration", base.migration, &mut ok),
        segmentation: flag(d, entries, "segmentation", base.segmentation, &mut ok),
        websocket: flag(d, entries, "websocket", base.websocket, &mut ok),
    };
    ok.then_some(http3)
}

fn parsed<T>(d: &mut Diags, entries: &[Entry], key: &str, parse: impl Fn(&str) -> Result<T, ValueError>, default: T, ok: &mut bool) -> T {
    let Some(e) = get(entries, key) else { return default };
    typed(d, &e.value, parse).unwrap_or_else(|| {
        *ok = false;
        default
    })
}

/// The memory of all connections. Less than this would be nothing for a single one that is far away.
fn parse_memory(s: &str) -> Result<u64, ValueError> {
    match value::parse_size(s)?.0 {
        n if n >= 1 << 20 => Ok(n),
        _ => Err(ValueError { message: format!("send_memory: ожидался размер от 1m: \"{s}\""), hint: None }),
    }
}

fn parse_idle(s: &str) -> Result<Duration, ValueError> {
    let time = value::parse_duration(s)?;
    if (Duration::from_secs(1)..=Duration::from_secs(600)).contains(&time) {
        return Ok(time);
    }
    Err(ValueError { message: format!("idle_timeout должен быть от 1s до 10m: \"{s}\""), hint: None })
}

fn parse_congestion(s: &str) -> Result<Congestion, ValueError> {
    match s {
        "cubic" => Ok(Congestion::Cubic),
        "newreno" => Ok(Congestion::NewReno),
        "bbr" => Ok(Congestion::Bbr),
        _ => Err(ValueError { message: format!("congestion: \"{s}\""), hint: Some("допустимы: cubic, newreno, bbr".into()) }),
    }
}
