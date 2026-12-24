//! Блок `log_forwards`: приём и пересылка журнала.


use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::listen::{Listener, check_listener_conflicts, decode_listen_addr};
use super::log::decode_log_targets;
use super::util::{block, bool_value, fields, get, typed, valid_ident};

const KEYS: &[&str] = &["bind", "dgram_bind", "log", "global", "maxconn", "timeout_client", "assume_rfc6587_ntf", "dont_parse_log", "host"];

/// Адреса, которые открывает `log_forwards`: TCP делит порты с сайтами и `tcp`, у UDP они свои.
#[derive(Default)]
struct Opened {
    tcp: Vec<(Listener, Pos)>,
    udp: Vec<(Listener, Pos)>,
}

/// `log_forwards: { <имя>: { ... } }`, в порядке файла, и TCP-адреса для проверки конфликтов.
/// `udp`: кто уже занял порты UDP.
pub(super) fn decode_log_forwards(d: &mut Diags, node: &Node, udp: Option<(Listener, Pos)>) -> (Vec<LogForwardDef>, Vec<(Listener, Pos)>) {
    let mut opened = Opened { udp: udp.into_iter().collect(), ..Opened::default() };
    let forwards = block(d, node).unwrap_or(&[]).iter().filter_map(|e| decode_one(d, e, &mut opened)).collect();
    check_listener_conflicts(&opened.udp, d);
    (forwards, opened.tcp)
}

fn decode_one(d: &mut Diags, e: &Entry, opened: &mut Opened) -> Option<LogForwardDef> {
    if !valid_ident(&e.key) {
        d.err(e.key_pos, format!("неверное имя log_forwards \"{}\"", e.key), None);
        return None;
    }
    let f = fields(d, &e.value, KEYS)?;
    let bind = addresses(d, f, "bind", &mut opened.tcp);
    let dgram_bind = addresses(d, f, "dgram_bind", &mut opened.udp);
    let targets = match get(f, "log") {
        Some(x) => decode_log_targets(d, &x.value),
        None => Some(Vec::new()),
    };
    let global = match get(f, "global") {
        Some(x) => bool_value(d, &x.value),
        None => Some(false),
    };
    let maxconn = match get(f, "maxconn") {
        Some(x) => typed(d, &x.value, |s| value::parse_count_in(s, "maxconn", 1, 100_000)),
        None => Some(LogForwardDef::DEFAULT_MAXCONN),
    };
    let timeout_client = match get(f, "timeout_client") {
        Some(x) => typed(d, &x.value, value::parse_duration),
        None => Some(LogForwardDef::DEFAULT_TIMEOUT_CLIENT),
    };
    let assume_ntf = match get(f, "assume_rfc6587_ntf") {
        Some(x) => bool_value(d, &x.value),
        None => Some(false),
    };
    let dont_parse = match get(f, "dont_parse_log") {
        Some(x) => bool_value(d, &x.value),
        None => Some(false),
    };
    let host = match get(f, "host") {
        Some(x) => typed(d, &x.value, parse_host),
        None => Some(HostPolicy::default()),
    };
    let (bind, dgram_bind, targets, global) = (bind?, dgram_bind?, targets?, global?);
    let (maxconn, timeout_client) = (maxconn?, timeout_client?);
    if bind.is_empty() && dgram_bind.is_empty() {
        d.err(e.key_pos, format!("log_forwards \"{}\": нет ни bind, ни dgram_bind — некого слушать", e.key), None);
        return None;
    }
    if targets.is_empty() && !global {
        d.err(e.key_pos, format!("log_forwards \"{}\": нет ни log, ни global — пересылать некуда", e.key), None);
        return None;
    }
    Some(LogForwardDef {
        name: e.key.clone(),
        bind,
        dgram_bind,
        global,
        targets,
        maxconn,
        timeout_client,
        assume_ntf: assume_ntf?,
        dont_parse: dont_parse?,
        host: host?,
        file: d.file().to_string(),
        line: e.key_pos.line,
    })
}

/// The keyword of `option host`.
fn parse_host(s: &str) -> Result<HostPolicy, value::ValueError> {
    Ok(match s {
        "replace" => HostPolicy::Replace,
        "fill" => HostPolicy::Fill,
        "keep" => HostPolicy::Keep,
        "append" => HostPolicy::Append,
        _ => return Err(value::ValueError { message: format!("недопустимое значение host \"{s}\""), hint: Some("допустимы: replace, fill, keep, append".into()) }),
    })
}

/// A list of addresses, at most [`LogForwardDef::MAX_BINDS`]; `opened` gets them too.
fn addresses(d: &mut Diags, f: &[Entry], key: &str, opened: &mut Vec<(Listener, Pos)>) -> Option<Vec<Address>> {
    let Some(x) = get(f, key) else { return Some(Vec::new()) };
    let items: &[Node] = match &x.value.kind {
        Kind::Seq(items) => items,
        _ => std::slice::from_ref(&x.value),
    };
    if items.len() > LogForwardDef::MAX_BINDS {
        d.err(x.value.pos, format!("{key}: больше {} адресов", LogForwardDef::MAX_BINDS), None);
        return None;
    }
    let mut out = Vec::new();
    for node in items {
        let addr = decode_listen_addr(d, node)?;
        if key == "dgram_bind" && matches!(addr, Address::Unix(_)) {
            d.err(node.pos, "dgram_bind принимает только UDP: :порт или IP:порт", None);
            return None;
        }
        opened.push((Listener { addr: addr.clone(), pos: Some(node.pos), default_label: None }, node.pos));
        out.push(addr);
    }
    Some(out)
}
