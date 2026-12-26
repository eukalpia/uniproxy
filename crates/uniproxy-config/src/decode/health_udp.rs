//! Проверки по UDP: `health.udp` — датаграмма и что ждать в ответ, `health.dns` — запрос имени.

use crate::error::Diags;
use crate::health_parse::{parse_escaped, parse_hex};
use crate::model::*;
use crate::syntax::{Entry, Node};

use super::util::{fields, get, text};

const KEYS: &[&str] = &["send", "send_binary", "begins", "begins_binary", "contains", "contains_binary"];
/// Больше не пройдёт одним пакетом по обычной сети.
const LONGEST: usize = 1200;
/// Чего у проверки одной датаграммой нет.
const OF_CONNECTIONS: &[&str] = &["then", "tcp", "tls", "sni", "send_proxy", "socks4", "h2"];

type Parse = fn(&str) -> Result<Vec<u8>, String>;

/// `udp` и `dns`: каждый задаёт и вид проверки. Вид без своего ключа — ошибка.
pub(super) fn decode_udp_keys(d: &mut Diags, entries: &[Entry], hc: &mut HealthCheck) {
    let (udp, dns) = (get(entries, "udp"), get(entries, "dns"));
    let typed = get(entries, "type").is_some();
    match (udp, dns) {
        (Some(_), Some(e)) => d.err(e.key_pos, "udp и dns вместе не задаются", None),
        (Some(e), None) if typed && !matches!(hc.kind, CheckKind::Udp { .. }) => d.err(e.key_pos, "udp задаётся только для вида udp", None),
        (None, Some(e)) if typed && !matches!(hc.kind, CheckKind::Dns { .. }) => d.err(e.key_pos, "dns задаётся только для вида dns", None),
        (Some(e), None) => hc.kind = decode_udp(d, &e.value).unwrap_or_default(),
        (None, Some(e)) => hc.kind = decode_dns(d, &e.value).unwrap_or_default(),
        (None, None) => {
            let missing = match hc.kind {
                CheckKind::Udp { .. } => ("вид \"udp\" требует блок udp", "пример: health: {udp: {send: \"ping\", contains: pong}}"),
                CheckKind::Dns { .. } => ("вид \"dns\" требует имя", "пример: health: {dns: example.org}"),
                _ => return,
            };
            if let Some(e) = get(entries, "type") {
                d.err(e.value.pos, missing.0, Some(missing.1.into()));
            }
            return;
        }
    }
    let foreign = |e: &&Entry| OF_CONNECTIONS.contains(&e.key.as_str()) || super::health::HTTP_KEYS.contains(&e.key.as_str());
    if let Some(e) = entries.iter().find(foreign) {
        d.err(e.key_pos, format!("у проверки по UDP нет {}: соединения нет", e.key), None);
    }
}

fn decode_udp(d: &mut Diags, node: &Node) -> Option<CheckKind> {
    let entries = fields(d, node, KEYS)?;
    let mut bytes = |plain: &str, hex: &str| {
        let (e, parse): (_, Parse) = match (get(entries, plain), get(entries, hex)) {
            (Some(_), Some(e)) => {
                d.err(e.key_pos, format!("{plain} и {hex} вместе не задаются"), None);
                return None;
            }
            (Some(e), None) => (e, parse_escaped),
            (None, Some(e)) => (e, parse_hex),
            (None, None) => return Some(None),
        };
        match parse(text(d, &e.value)?) {
            Ok(b) if b.len() <= LONGEST => Some(Some(b)),
            Ok(_) => {
                d.err(e.value.pos, format!("{}: не больше {LONGEST} байт", e.key), None);
                None
            }
            Err(m) => {
                d.err(e.value.pos, m, None);
                None
            }
        }
    };
    let (send, begins, contains) = (bytes("send", "send_binary"), bytes("begins", "begins_binary"), bytes("contains", "contains_binary"));
    let Some(send) = send? else {
        d.err(node.pos, "udp: нет send: без датаграммы сервер ничего не ответит", Some("пример: udp: {send: \"ping\", contains: pong}".into()));
        return None;
    };
    Some(CheckKind::Udp { send, begins: begins?.unwrap_or_default(), contains: contains?.unwrap_or_default() })
}

fn decode_dns(d: &mut Diags, node: &Node) -> Option<CheckKind> {
    let name = text(d, node)?;
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if name != "." && (trimmed.len() > 253 || !trimmed.split('.').all(label)) {
        d.err(node.pos, format!("dns: \"{name}\" не имя DNS"), Some("пример: dns: example.org; точка — корень".into()));
        return None;
    }
    Some(CheckKind::Dns { name: name.to_string() })
}
