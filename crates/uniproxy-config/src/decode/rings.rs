//! Кольцевые буферы журнала: блок `rings` и проверка целей `ring@<имя>` в журнале.

use uniproxy_syslog::{Destination, Format, LogDirective};

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{block, fields, get, plain_typed, required, text, typed, valid_ident};

const RING_KEYS: &[&str] = &["description", "format", "maxlen", "size", "timeouts", "servers"];
const TIMEOUT_KEYS: &[&str] = &["connect", "server"];
const SERVER_KEYS: &[&str] = &["address", "log_proto", "max_reuse"];
const MAX_RINGS: usize = 64;
const MAX_RING_SERVERS: usize = 16;

/// `rings: { <имя>: { ... } }`, in the order of the file.
pub(super) fn decode_rings(d: &mut Diags, node: &Node) -> Option<Vec<RingDef>> {
    let entries = block(d, node)?;
    if entries.len() > MAX_RINGS {
        d.err(node.pos, format!("больше {MAX_RINGS} буферов журнала"), None);
        return None;
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut ok = true;
    for e in entries {
        match decode_ring(d, e) {
            Some(r) => out.push(r),
            None => ok = false,
        }
    }
    ok.then_some(out)
}

fn decode_ring(d: &mut Diags, e: &Entry) -> Option<RingDef> {
    if !valid_ident(&e.key) {
        d.err(e.key_pos, format!("неверное имя буфера \"{}\"", e.key), Some("буквы, цифры и _ без пробелов".into()));
        return None;
    }
    let f = fields(d, &e.value, RING_KEYS)?;
    let description = match get(f, "description") {
        Some(x) => typed(d, &x.value, value::parse_description),
        None => Some(e.key.clone()),
    };
    let format = match get(f, "format") {
        Some(x) => typed(d, &x.value, parse_format).map(Some),
        None => Some(None),
    };
    let maxlen = match get(f, "maxlen") {
        Some(x) => typed(d, &x.value, |s| value::parse_size_between(s, "maxlen", 80, 65535)).map(|v| Some(v as usize)),
        None => Some(None),
    };
    let size = match get(f, "size") {
        Some(x) => typed(d, &x.value, |s| value::parse_size_between(s, "size", RingDef::MIN_SIZE, 1 << 30)).map(|v| v as usize),
        None => Some(RingDef::DEFAULT_SIZE),
    };
    let (connect, server) = decode_timeouts(d, f);
    let servers = match get(f, "servers") {
        Some(x) => decode_servers(d, &x.value),
        None => Some(Vec::new()),
    };
    Some(RingDef {
        name: e.key.clone(),
        description: description?,
        format: format?,
        maxlen: maxlen?,
        size: size?,
        connect: connect?,
        server: server?,
        servers: servers?,
        file: d.file().to_string(),
        line: e.key_pos.line,
    })
}

fn decode_timeouts(d: &mut Diags, f: &[Entry]) -> (Option<std::time::Duration>, Option<std::time::Duration>) {
    let Some(x) = get(f, "timeouts") else {
        return (Some(RingDef::DEFAULT_TIMEOUT_CONNECT), Some(RingDef::DEFAULT_TIMEOUT_SERVER));
    };
    let Some(t) = fields(d, &x.value, TIMEOUT_KEYS) else {
        return (None, None);
    };
    let connect = match get(t, "connect") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(RingDef::DEFAULT_TIMEOUT_CONNECT),
    };
    let server = match get(t, "server") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(RingDef::DEFAULT_TIMEOUT_SERVER),
    };
    (connect, server)
}

/// The keyword `format` of a ring: the formats of HAProxy's `ring` section.
fn parse_format(s: &str) -> Result<Format, value::ValueError> {
    Ok(match s {
        "local" => Format::Local,
        "rfc3164" => Format::Rfc3164,
        "rfc5424" => Format::Rfc5424,
        "priority" => Format::Priority,
        "short" => Format::Short,
        "timed" => Format::Timed,
        "iso" => Format::Iso,
        "raw" => Format::Raw,
        _ => return Err(value::ValueError { message: format!("недопустимый формат \"{s}\""), hint: Some("допустимы: iso, local, raw, rfc3164, rfc5424, short, priority, timed".into()) }),
    })
}

fn decode_servers(d: &mut Diags, node: &Node) -> Option<Vec<RingServer>> {
    let entries = block(d, node)?;
    if entries.len() > MAX_RING_SERVERS {
        d.err(node.pos, format!("больше {MAX_RING_SERVERS} серверов у одного буфера"), None);
        return None;
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut ok = true;
    for e in entries {
        match decode_server(d, e) {
            Some(s) => out.push(s),
            None => ok = false,
        }
    }
    ok.then_some(out)
}

fn decode_server(d: &mut Diags, e: &Entry) -> Option<RingServer> {
    if !valid_ident(&e.key) {
        d.err(e.key_pos, format!("неверное имя сервера журнала \"{}\"", e.key), None);
        return None;
    }
    let f = fields(d, &e.value, SERVER_KEYS)?;
    let addr = required(d, f, e.value.pos, "address")?;
    let host = text(d, addr)?;
    let server = match LogDirective::parse(&format!("tcp@{host} local0")) {
        Ok(LogDirective { destination: Destination::Tcp(server), .. }) => server,
        Ok(_) => {
            d.err(addr.pos, format!("адрес \"{host}\" не TCP-адрес"), Some("например 127.0.0.1:6514".into()));
            return None;
        }
        Err(err) => {
            d.err(addr.pos, format!("неверный адрес сервера журнала: {err}"), Some("например 127.0.0.1:6514".into()));
            return None;
        }
    };
    let proto = match get(f, "log_proto") {
        Some(x) => match text(d, &x.value)? {
            "legacy" => LogProto::Legacy,
            "octet-count" => LogProto::OctetCount,
            other => {
                d.err(x.value.pos, format!("неизвестный log_proto \"{other}\""), Some("допустимы legacy и octet-count".into()));
                return None;
            }
        },
        None => LogProto::Legacy,
    };
    let max_reuse = match get(f, "max_reuse") {
        Some(x) => plain_typed(d, &x.value, "ожидалось -1 или целое число от 0", super::backend::parse_max_reuse)?,
        None => None,
    };
    Some(RingServer { name: e.key.clone(), server, proto, max_reuse, file: d.file().to_string(), line: e.key_pos.line })
}

/// A `ring@<имя>` target must name a declared `rings` entry. `targets` are the `log` targets of
/// the global block, of the sites and of the TCP listeners.
pub(super) fn check_ring_targets<'a>(d: &mut Diags, rings: &[RingDef], targets: impl IntoIterator<Item = &'a RuleText>) {
    for t in targets {
        let Ok(LogDirective { destination: Destination::Ring(name), .. }) = LogDirective::parse(&t.text) else {
            continue;
        };
        if !rings.iter().any(|r| r.name == name) {
            d.err(Pos { line: t.line, col: t.col }, format!("буфер ring \"{name}\" не объявлен"), Some("объявите его в блоке rings".into()));
        }
    }
}
