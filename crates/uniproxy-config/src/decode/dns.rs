//! Block `dns`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

use super::util::{block, fields, get, parse_count, plain_typed, text, typed};

const RESOLVER_KEYS: [&str; 8] = ["servers", "every", "timeout", "attempts", "prefer", "networks", "packet_size", "hold"];
const HOLD_KEYS: [&str; 6] = ["nx", "refused", "timeout", "other", "obsolete", "valid"];

/// `dns: { servers, every, ..., zones: { <domain>: { servers, every, ... } } }`. A zone takes from
/// the main block what it does not say itself.
pub(super) fn decode_dns(d: &mut Diags, node: &Node) -> Option<Dns> {
    let mut keys = RESOLVER_KEYS.to_vec();
    keys.extend(["zones", "accept"]);
    let entries = fields(d, node, &keys)?;
    let main = resolver(d, entries, &Resolver::default());
    let mut zones = Vec::new();
    if let Some(e) = get(entries, "zones") {
        for zone in block(d, &e.value)? {
            let name = zone.key.trim_start_matches('.').to_ascii_lowercase();
            if !value::is_server_name(&name) {
                d.err(zone.key_pos, format!("неверное имя зоны \"{}\"", zone.key), Some("например consul или corp.example".into()));
                continue;
            }
            let Some(f) = fields(d, &zone.value, &RESOLVER_KEYS) else { continue };
            if get(f, "servers").is_none() {
                d.err(zone.key_pos, "у зоны нет servers: чем она отличается от остальных имён?", Some("servers: [адрес] или servers: system".into()));
                continue;
            }
            if let Some(r) = resolver(d, f, main.as_ref().unwrap_or(&Resolver::default())) {
                zones.push((name, r));
            }
        }
    }
    let accept = match get(entries, "accept") {
        Some(e) => typed(d, &e.value, value::parse_accept_family),
        None => Some(AcceptFamily::Both),
    };
    Some(Dns { main: main?, zones, accept: accept? })
}

fn resolver(d: &mut Diags, entries: &[Entry], base: &Resolver) -> Option<Resolver> {
    let mut period = |key: &str, default: Duration| match get(entries, key) {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(default),
    };
    let every = period("every", base.every);
    let timeout = period("timeout", base.timeout);
    let servers = match get(entries, "servers") {
        Some(e) => decode_servers(d, &e.value),
        None => Some(base.servers.clone()),
    };
    let attempts = match get(entries, "attempts") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| within(s, 1, 10)),
        None => Some(base.attempts),
    };
    let packet_size = match get(entries, "packet_size") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| within(s, 512, 8192)),
        None => Some(u32::from(base.packet_size)),
    };
    let prefer = match get(entries, "prefer") {
        Some(e) => decode_family(d, &e.value),
        None => Some(base.prefer),
    };
    let networks = match get(entries, "networks") {
        Some(e) => super::global::decode_networks(d, &e.value),
        None => Some(base.networks.clone()),
    };
    let hold = match get(entries, "hold") {
        Some(e) => decode_hold(d, &e.value, base.hold),
        None => Some(base.hold),
    };
    Some(Resolver {
        servers: servers?,
        every: every?,
        timeout: timeout?,
        attempts: attempts?,
        prefer: prefer?,
        networks: networks?,
        packet_size: packet_size? as u16,
        hold: hold?,
    })
}

/// `prefer`
pub(super) fn decode_family(d: &mut Diags, node: &Node) -> Option<IpFamily> {
    typed(d, node, |s| match s {
        "ipv4" => Ok(IpFamily::V4),
        "ipv6" => Ok(IpFamily::V6),
        _ => Err(ValueError { message: format!("prefer: ipv4 или ipv6, а не \"{s}\""), hint: None }),
    })
}

fn within(s: &str, min: u64, max: u64) -> Result<u32, ValueError> {
    match parse_count(s)? {
        n if (min..=max).contains(&n) => Ok(n as u32),
        n => Err(ValueError { message: format!("число {n} вне диапазона {min}..{max}"), hint: None }),
    }
}

/// `system`, one address or a list.
fn decode_servers(d: &mut Diags, node: &Node) -> Option<Option<Vec<SocketAddr>>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ if text(d, node)? == "system" => return Some(None),
        _ => vec![node],
    };
    if items.is_empty() {
        d.err(node.pos, "список servers пуст", Some("servers: system — спрашивать систему".into()));
        return None;
    }
    let mut out = Vec::new();
    for item in &items {
        let addr = typed(d, item, parse_server)?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    Some(Some(out))
}

/// `10.0.0.2`, `10.0.0.2:5353`, `::1`, `[::1]:5353`. The port is 53 by default.
fn parse_server(s: &str) -> Result<SocketAddr, ValueError> {
    let ip = || s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53));
    s.parse().or_else(|_| ip()).ok().filter(|a: &SocketAddr| a.port() != 0).ok_or_else(|| ValueError {
        message: format!("неверный адрес DNS-сервера \"{s}\""),
        hint: Some("нужен IP-адрес, порт по желанию: 10.0.0.2 или 10.0.0.2:5353".into()),
    })
}

/// Durations, or `forever`.
fn decode_hold(d: &mut Diags, node: &Node, base: DnsHold) -> Option<DnsHold> {
    let entries = fields(d, node, &HOLD_KEYS)?;
    let mut period = |key: &str, default: Option<Duration>| match get(entries, key) {
        Some(e) => typed(d, &e.value, |s| if s == "forever" { Ok(None) } else { value::parse_duration(s).map(Some) }),
        None => Some(default),
    };
    let (nx, refused) = (period("nx", base.nx), period("refused", base.refused));
    let (timeout, other) = (period("timeout", base.timeout), period("other", base.other));
    let obsolete = match get(entries, "obsolete") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(base.obsolete),
    };
    let valid = match get(entries, "valid") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(base.valid),
    };
    Some(DnsHold { nx: nx?, refused: refused?, timeout: timeout?, other: other?, obsolete: obsolete?, valid: valid? })
}

/// `resolvers: { <name>: { servers, timeout, attempts, packet_size, hold } }`: the DNS servers that
/// `do-resolve` asks. The same keys as `dns`; `servers` is required, since there is no system
/// resolver behind `do-resolve`.
pub(super) fn decode_resolvers(d: &mut Diags, node: &Node) -> Option<Vec<(String, Resolver)>> {
    let mut out = Vec::new();
    for item in block(d, node)? {
        let name = item.key.clone();
        if !value::is_server_name(&name) {
            d.err(item.key_pos, format!("неверное имя resolvers \"{name}\""), Some("например mydns".into()));
            continue;
        }
        let Some(f) = fields(d, &item.value, &RESOLVER_KEYS) else { continue };
        match get(f, "servers") {
            None => d.err(item.key_pos, "у resolvers нет servers: do-resolve спрашивает только серверы", Some("servers: [адрес]".into())),
            Some(e) => match decode_servers(d, &e.value) {
                Some(Some(_)) => {
                    if let Some(r) = resolver(d, f, &Resolver::default()) {
                        out.push((name, r));
                    }
                }
                Some(None) => d.err(e.value.pos, "servers: system не годится для do-resolve", Some("servers: [адрес]".into())),
                None => {}
            },
        }
    }
    Some(out)
}
