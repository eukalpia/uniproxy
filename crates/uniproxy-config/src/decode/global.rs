//! Глобальные блоки `api`, `run` и `limits`.

use std::time::Duration;

use std::path::PathBuf;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::http2::{decode_http2, decode_http2_upstream};
use super::http3::decode_http3;
use super::util::{LIST_MSG, bool_value, fields, get, path_text, plain_typed, string_list, text, typed};

const API_KEYS: &[&str] = &["token", "max_payload", "session_timeout"];
const RUN_KEYS: &[&str] = &[
    "user",
    "group",
    "chroot",
    "pidfile",
    "hard_stop_after",
    "close_spread",
    "cpu_map",
    "node",
    "description",
    "max_open_files",
    "open_files_hard",
    "strict_limits",
    "mworker_max_reloads",
    "worker_id",
    "anon_key",
    "quiet",
    "zero_warning",
    "warn_blocked_after",
    "nice",
    "nice_at_start",
    "proxy_v2_never_local",
    "unreliable_rules",
    "cluster_secret",
    "jwt_decrypt_alg",
    "jwt_decrypt_enc",
    "external_checks",
];

const SERVER_STATE_KEYS: &[&str] = &["file", "save"];

const LIMITS_KEYS: &[&str] = &[
    "spread_checks",
    "max_spread_checks",
    "max_checks",
    "max_header",
    "max_body",
    "max_connections",
    "max_tls_connections",
    "max_connections_per_second",
    "max_sessions_per_second",
    "max_tls_per_second",
    "max_compression_rate",
    "max_compression_cpu",
    "max_compressions",
    "max_pipes",
    "spread_connections",
    "peers_max_updates",
    "http10_payload",
    "streams_elasticity",
    "glitches_cpu",
    "header_timeout",
    "keepalive_timeout",
    "handshake_timeout",
    "max_header_fields",
    "http2",
    "http2_upstream",
    "http3",
    "sockets",
    "vars",
];

/// `trusted_proxies: [10.0.0.0/8, 192.0.2.7, unix, ...]`.
pub(super) fn decode_trusted_proxies(d: &mut Diags, node: &Node) -> Option<Trusted> {
    let is_unix = |n: &Node| matches!(&n.kind, Kind::Scalar { text, .. } if text == "unix");
    let items = networks_of(d, node)?;
    let (unix, nets): (Vec<&Node>, Vec<&Node>) = items.iter().partition(|n| is_unix(n));
    Some(Trusted { nets: parse_networks(d, nets)?, unix: !unix.is_empty() })
}

/// `[10.0.0.0/8, 192.0.2.7, ...]`.
pub(super) fn decode_networks(d: &mut Diags, node: &Node) -> Option<Vec<IpNet>> {
    let items = networks_of(d, node)?;
    parse_networks(d, items)
}

fn networks_of<'a>(d: &mut Diags, node: &'a Node) -> Option<&'a [Node]> {
    match &node.kind {
        Kind::Seq(items) => Some(items),
        _ => {
            d.err(node.pos, LIST_MSG, Some("например [10.0.0.0/8, 192.0.2.7]".into()));
            None
        }
    }
}

fn parse_networks<'a>(d: &mut Diags, items: impl IntoIterator<Item = &'a Node>) -> Option<Vec<IpNet>> {
    let nets: Vec<Option<IpNet>> = items.into_iter().map(|n| typed(d, n, value::parse_ip_net)).collect();
    nets.into_iter().collect()
}

/// `api: { token: "<секрет>" | "env:ИМЯ" }`.
pub(super) fn decode_api(d: &mut Diags, node: &Node) -> Option<ApiConfig> {
    let entries = fields(d, node, API_KEYS)?;
    let max_payload = match get(entries, "max_payload") {
        Some(e) => match typed(d, &e.value, value::parse_size)? {
            size if (1 << 10..=64 << 20).contains(&size.0) => size,
            _ => {
                d.err(e.value.pos, "api.max_payload: от 1k до 64m", None);
                return None;
            }
        },
        None => ApiConfig::default().max_payload,
    };
    let session_timeout = match get(entries, "session_timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration)?,
        None => ApiConfig::default().session_timeout,
    };
    let token = match get(entries, "token") {
        Some(e) => Some(decode_token(d, &e.value)?),
        None => None,
    };
    Some(ApiConfig { token, max_payload, session_timeout })
}

/// Токен для команд: сам или `env:ИМЯ`.
pub(super) fn decode_token(d: &mut Diags, node: &Node) -> Option<String> {
    let raw = text(d, node)?;
    let token = match raw.strip_prefix("env:") {
        Some(var) => match std::env::var(var) {
            Ok(v) => v,
            Err(_) => {
                d.err(node.pos, format!("переменная окружения {var} не задана"), None);
                return None;
            }
        },
        None => raw.to_string(),
    };
    if token.len() < 24 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        d.err(node.pos, "токен API: не короче 24 печатных символов без пробелов", Some("например: openssl rand -hex 24".into()));
        return None;
    }
    Some(token)
}

/// `server_state: { file, save }`.
pub(super) fn decode_server_state(d: &mut Diags, node: &Node) -> Option<ServerStateFile> {
    let entries = fields(d, node, SERVER_STATE_KEYS)?;
    let Some(e) = get(entries, "file") else {
        d.err(node.pos, "server_state: нужен file (путь к файлу состояния)", None);
        return None;
    };
    let file = path_text(d, &e.value)?;
    let save = match get(entries, "save") {
        Some(e) => bool_value(d, &e.value)?,
        None => true,
    };
    Some(ServerStateFile { file, save })
}

/// `stats_file: <путь>`: the file of the counters (HAProxy `stats-file`). Empty is an error.
pub(super) fn decode_stats_file(d: &mut Diags, node: &Node) -> Option<std::path::PathBuf> {
    let path = text(d, node)?;
    if path.is_empty() {
        d.err(node.pos, "stats_file: пустой путь", None);
        return None;
    }
    if path.chars().any(char::is_control) {
        d.err(node.pos, "в пути не может быть управляющих символов", None);
        return None;
    }
    Some(std::path::PathBuf::from(path))
}

/// `run: { user, group, chroot }`.
pub(super) fn decode_run(d: &mut Diags, node: &Node) -> Option<RunAs> {
    let entries = fields(d, node, RUN_KEYS)?;
    let mut r = RunAs::default();
    let mut ok = true;
    for (key, slot) in [("user", &mut r.user), ("group", &mut r.group)] {
        if let Some(e) = get(entries, key) {
            *slot = typed(d, &e.value, value::parse_account);
            ok &= slot.is_some();
        }
    }
    if let Some(e) = get(entries, "chroot") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') && !p.chars().any(char::is_control) => r.chroot = Some(PathBuf::from(p)),
            Some(p) if p.chars().any(char::is_control) => {
                d.err(e.value.pos, "в пути не может быть управляющих символов", None);
                ok = false;
            }
            Some(p) => {
                d.err(e.value.pos, format!("chroot должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "pidfile") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') && !p.chars().any(char::is_control) => r.pidfile = Some(PathBuf::from(p)),
            Some(p) if p.chars().any(char::is_control) => {
                d.err(e.value.pos, "в пути не может быть управляющих символов", None);
                ok = false;
            }
            Some(p) => {
                d.err(e.value.pos, format!("pidfile должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "hard_stop_after") {
        match typed(d, &e.value, value::parse_duration) {
            Some(t) => r.hard_stop_after = t,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "close_spread") {
        match typed(d, &e.value, value::parse_close_spread) {
            Some(CloseSpread::Over(t)) if t >= r.hard_stop_after => {
                let text = format!("close_spread должен быть меньше hard_stop_after ({:?}): иначе часть соединений оборвётся", r.hard_stop_after);
                d.err(e.value.pos, text, Some("увеличьте hard_stop_after или уменьшите close_spread".into()));
                ok = false;
            }
            Some(s) => r.close_spread = s,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "cpu_map") {
        match typed(d, &e.value, value::parse_cpu_map) {
            Some(m) => r.cpu_map = m,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "node") {
        match typed(d, &e.value, value::parse_node_name) {
            Some(n) => r.node = Some(n),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "description") {
        match typed(d, &e.value, value::parse_description) {
            Some(t) => r.description = Some(t),
            None => ok = false,
        }
    }
    for (key, slot) in [("max_open_files", &mut r.max_open_files), ("open_files_hard", &mut r.open_files_hard)] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, |s| value::parse_count_in(s, key, 1, 10_000_000)) {
                Some(n) => *slot = Some(u64::from(n)),
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "mworker_max_reloads") {
        match typed(d, &e.value, |s| value::parse_count_in(s, "mworker_max_reloads", 0, u32::MAX)) {
            Some(n) => r.mworker_max_reloads = n,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "anon_key") {
        match plain_typed(d, &e.value, "ожидалось целое число от 0 до 4294967295", parse_anon_key) {
            Some(key) => r.anon_key = key,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "worker_id") {
        match typed(d, &e.value, value::parse_worker_id) {
            Some(id) => r.worker_id = Some(id),
            None => ok = false,
        }
    }
    for (key, slot) in [("strict_limits", &mut r.strict_limits), ("quiet", &mut r.quiet), ("zero_warning", &mut r.zero_warning), ("proxy_v2_never_local", &mut r.proxy_v2_never_local)] {
        if let Some(e) = get(entries, key) {
            match bool_value(d, &e.value) {
                Some(b) => *slot = b,
                None => ok = false,
            }
        }
    }
    for (key, slot) in [("jwt_decrypt_alg", &mut r.jwt_decrypt_alg), ("jwt_decrypt_enc", &mut r.jwt_decrypt_enc)] {
        if let Some(e) = get(entries, key) {
            match string_list(d, &e.value, key) {
                Some(names) => *slot = Some(names.into_iter().map(|(name, _)| name).collect()),
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "cluster_secret") {
        let secret = text(d, &e.value).and_then(|raw| match raw.strip_prefix("env:") {
            Some(var) => std::env::var(var).map_err(|_| d.err(e.value.pos, format!("переменная окружения {var} не задана"), None)).ok(),
            None => Some(raw.to_owned()),
        });
        match secret {
            Some(s) if s.len() >= 16 => r.cluster_secret = Some(Secret(s)),
            Some(_) => {
                d.err(e.value.pos, "cluster_secret: не короче 16 символов", Some("например: openssl rand -hex 24".into()));
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "external_checks") {
        match super::health_external::decode_allowed(d, &e.value) {
            Ok(allowed) => r.external_checks = allowed,
            Err(()) => ok = false,
        }
    }
    if let Some(e) = get(entries, "unreliable_rules") {
        match typed(d, &e.value, value::parse_unreliable_rules) {
            Some(how) => r.unreliable_rules = how,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "warn_blocked_after") {
        match typed(d, &e.value, value::parse_duration) {
            Some(t) if (Duration::from_millis(1)..=Duration::from_secs(1)).contains(&t) => r.warn_blocked_after = Some(t),
            Some(_) => {
                d.err(e.value.pos, "warn_blocked_after: от 1ms до 1s", None);
                ok = false;
            }
            None => ok = false,
        }
    }
    for (key, slot) in [("nice", &mut r.nice), ("nice_at_start", &mut r.nice_at_start)] {
        if let Some(e) = get(entries, key) {
            match plain_typed(d, &e.value, "ожидалось целое число от -20 до 19", parse_nice) {
                Some(n) => *slot = Some(n),
                None => ok = false,
            }
        }
    }
    ok.then_some(r)
}

pub(super) fn decode_limits(d: &mut Diags, node: &Node) -> Option<Limits> {
    let entries = fields(d, node, LIMITS_KEYS)?;
    let base = Limits::default();
    let max_header = match get(entries, "max_header") {
        Some(e) => typed(d, &e.value, value::parse_size),
        None => Some(base.max_header),
    };
    let max_body = match get(entries, "max_body") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(base.max_body),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(base.max_connections),
    };
    let mut counts = [None; 4];
    let names = ["max_tls_connections", "max_connections_per_second", "max_sessions_per_second", "max_tls_per_second"];
    for (key, slot) in names.into_iter().zip(&mut counts) {
        if let Some(e) = get(entries, key) {
            *slot = Some(typed(d, &e.value, |s| value::parse_count_in(s, key, 1, 10_000_000))?);
        }
    }
    let [max_tls_connections, connections, sessions, tls] = counts;
    let max_compression_rate = match get(entries, "max_compression_rate") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let max_compression_cpu = match get(entries, "max_compression_cpu") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_compression_cpu", 1, 100)).map(|n| n as u8),
        None => Some(base.max_compression_cpu),
    };
    let peers_max_updates = match get(entries, "peers_max_updates") {
        Some(e) => match typed(d, &e.value, value::parse_max_connections) {
            Some(v) if (1..=100_000).contains(&v) => Some(v),
            Some(_) => {
                d.err(e.value.pos, "peers_max_updates: от 1 до 100000", None);
                None
            }
            None => None,
        },
        None => Some(base.peers_max_updates),
    };
    let max_compressions = match get(entries, "max_compressions") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(base.max_compressions),
    };
    let max_pipes = match get(entries, "max_pipes") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_pipes", 0, 1_000_000).map(Some)),
        None => Some(base.max_pipes),
    };
    let spread_connections = match get(entries, "spread_connections") {
        Some(e) => match text(d, &e.value) {
            Some("load") => Some(SpreadConnections::Load),
            Some("even") => Some(SpreadConnections::Even),
            Some("off") => Some(SpreadConnections::Off),
            Some(other) => {
                d.err(e.value.pos, format!("spread_connections: \"{other}\" неизвестно"), Some("load, even или off".into()));
                None
            }
            None => None,
        },
        None => Some(base.spread_connections),
    };
    let spread_checks = match get(entries, "spread_checks") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "spread_checks", 0, 50).map(|v| v as u8)),
        None => Some(base.spread_checks),
    };
    let streams_elasticity = match get(entries, "streams_elasticity") {
        Some(e) => match typed(d, &e.value, |s| value::parse_count_in(s, "streams_elasticity", 0, 1_000_000)) {
            Some(1..=99) => {
                d.err(e.value.pos, "streams_elasticity: 0 или не меньше 100: у каждого соединения есть хотя бы один запрос", None);
                None
            }
            n => n,
        },
        None => Some(base.streams_elasticity),
    };
    let http10_payload = match get(entries, "http10_payload") {
        Some(e) => bool_value(d, &e.value),
        None => Some(base.http10_payload),
    };
    let glitches_cpu = match get(entries, "glitches_cpu") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "glitches_cpu", 0, 100).map(|v| v as u8)),
        None => Some(base.glitches_cpu),
    };
    let max_checks = match get(entries, "max_checks") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_checks", 0, 1_000_000)),
        None => Some(base.max_checks),
    };
    let max_spread_checks = match get(entries, "max_spread_checks") {
        Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
        None => Some(base.max_spread_checks),
    };
    let header_timeout = match get(entries, "header_timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(base.header_timeout),
    };
    let keepalive_timeout = match get(entries, "keepalive_timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(base.keepalive_timeout),
    };
    let handshake_timeout = match get(entries, "handshake_timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
        None => Some(None),
    };
    let max_header_fields = match get(entries, "max_header_fields") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_header_fields", 1, 32_767)),
        None => Some(base.max_header_fields),
    };
    let http2 = match get(entries, "http2") {
        Some(e) => decode_http2(d, &e.value),
        None => Some(base.http2.clone()),
    };
    let http2_upstream = match get(entries, "http2_upstream") {
        Some(e) => decode_http2_upstream(d, &e.value),
        None => Some(base.http2_upstream.clone()),
    };
    let http3 = match get(entries, "http3") {
        Some(e) => decode_http3(d, &e.value),
        None => Some(base.http3.clone()),
    };
    let sockets = match get(entries, "sockets") {
        Some(e) => super::sockets::decode_sockets(d, &e.value),
        None => Some(base.sockets),
    };
    let vars = match get(entries, "vars") {
        Some(e) => decode_var_limits(d, &e.value),
        None => Some(base.vars),
    };
    Some(Limits {
        vars: vars?,
        spread_checks: spread_checks?,
        max_spread_checks: max_spread_checks?,
        max_checks: max_checks?,
        sockets: sockets?,
        max_compressions: max_compressions?,
        max_pipes: max_pipes?,
        spread_connections: spread_connections?,
        peers_max_updates: peers_max_updates?,
        http10_payload: http10_payload?,
        streams_elasticity: streams_elasticity?,
        glitches_cpu: glitches_cpu?,
        max_connections: max_connections?,
        max_tls_connections,
        max_connections_per_second: connections.unwrap_or(0),
        max_sessions_per_second: sessions.unwrap_or(0),
        max_tls_per_second: tls.unwrap_or(0),
        max_compression_rate: max_compression_rate?,
        max_compression_cpu: max_compression_cpu?,
        max_header: max_header?,
        max_body: max_body?,
        header_timeout: header_timeout?,
        keepalive_timeout: keepalive_timeout?,
        handshake_timeout: handshake_timeout?,
        max_header_fields: max_header_fields?,
        http2: http2?,
        http2_upstream: http2_upstream?,
        http3: http3?,
    })
}

/// `vars: { global, proc, sess, txn, reqres, check, from_map_max }`: sizes of the variables
/// (`tune.vars.*`), in bytes, and the entries of `set-vars-from-map` per evaluation.
fn decode_var_limits(d: &mut Diags, node: &Node) -> Option<VarLimits> {
    let entries = fields(d, node, &["global", "proc", "sess", "txn", "reqres", "check", "from_map_max"])?;
    let mut limits = VarLimits::default();
    for (key, slot) in [
        ("global", &mut limits.global),
        ("proc", &mut limits.proc),
        ("sess", &mut limits.sess),
        ("txn", &mut limits.txn),
        ("reqres", &mut limits.reqres),
        ("check", &mut limits.check),
    ] {
        if let Some(e) = get(entries, key) {
            *slot = typed(d, &e.value, |s| {
                // A plain number is bytes, as in HAProxy; otherwise a size with a unit, `16k`.
                if s.bytes().all(|b| b.is_ascii_digit()) {
                    value::parse_count_in(s, key, 0, u32::MAX).map(u64::from)
                } else {
                    value::parse_size(s).map(|b| b.0)
                }
            })?;
        }
    }
    if let Some(e) = get(entries, "from_map_max") {
        limits.from_map_max = typed(d, &e.value, |s| value::parse_count_in(s, "from_map_max", 0, u32::MAX))?;
    }
    Some(limits)
}

/// `run.nice`: a priority of setpriority(2).
fn parse_nice(s: &str) -> Result<i32, value::ValueError> {
    let n = s.parse().ok().filter(|n| (-20..=19).contains(n));
    n.ok_or_else(|| value::ValueError { message: format!("ожидалось целое число от -20 до 19, а не \"{s}\""), hint: None })
}

/// `run.anon_key`: a number of 32 bits.
fn parse_anon_key(s: &str) -> Result<u32, value::ValueError> {
    s.parse().map_err(|_| value::ValueError { message: format!("anon_key: ожидалось целое число от 0 до 4294967295, а не \"{s}\""), hint: None })
}
