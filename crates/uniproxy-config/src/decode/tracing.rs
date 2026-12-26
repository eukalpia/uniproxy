//! Блок `tracing` верхнего уровня и ключ `tracing` сайтов и маршрутов.

use std::time::Duration;

use crate::error::{Diags, first_at};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value::{self, ValueError};

use super::util::{block, fields, get, is_reserved_header, path_text, required, text, typed, valid_header_name};

const KEYS: &[&str] = &["endpoint", "service", "sample", "headers", "attributes", "trust_parent", "ca", "queue", "timeout"];

/// Больше не бывает: это ограничивает каждый запрос к коллектору.
const MOST_ENTRIES: usize = 64;
const MOST_TEXT: usize = 4096;

pub(super) fn decode_tracing(d: &mut Diags, node: &Node) -> Option<Tracing> {
    let entries = fields(d, node, KEYS)?;
    let endpoint = required(d, entries, node.pos, "endpoint").and_then(|n| typed(d, n, parse_endpoint));
    let service = match get(entries, "service") {
        None => Some("uniproxy".to_owned()),
        Some(e) => named_text(d, &e.value, "service"),
    };
    let sample = match get(entries, "sample") {
        None => Some(1_000_000),
        Some(e) => typed(d, &e.value, parse_sample),
    };
    let headers = match get(entries, "headers") {
        None => Some(Vec::new()),
        Some(e) => decode_headers(d, &e.value),
    };
    let attributes = match get(entries, "attributes") {
        None => Some(Vec::new()),
        Some(e) => decode_attributes(d, &e.value),
    };
    let trust_parent = match get(entries, "trust_parent") {
        None => Some(TrustParent::default()),
        Some(e) => typed(d, &e.value, |s| match s {
            "trusted" => Ok(TrustParent::Trusted),
            "always" => Ok(TrustParent::Always),
            "never" => Ok(TrustParent::Never),
            _ => Err(ValueError { message: format!("trust_parent: \"{s}\""), hint: Some("trusted, always или never".into()) }),
        }),
    };
    let ca = match get(entries, "ca") {
        None => Some(None),
        Some(e) => path_text(d, &e.value).map(Some),
    };
    if let (Some(e), Some(to)) = (get(entries, "ca"), &endpoint)
        && !to.https
    {
        d.err(e.key_pos, "ca нужен только для https://", None);
        return None;
    }
    let queue = match get(entries, "queue") {
        None => Some(32_768),
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "queue", 16, 1_000_000)),
    };
    let timeout = match get(entries, "timeout") {
        None => Some(Duration::from_secs(5)),
        Some(e) => typed(d, &e.value, value::parse_duration),
    };
    Some(Tracing {
        endpoint: endpoint?,
        service: service?,
        sample: sample?,
        headers: headers?,
        attributes: attributes?,
        trust_parent: trust_parent?,
        ca: ca?,
        queue: queue?,
        timeout: timeout?,
    })
}

/// Без блока верхнего уровня `tracing` сайта или маршрута ничего бы не значил.
pub(super) fn check_uses(d: &mut Diags, sites: &Node) {
    let Kind::Map(sites) = &sites.kind else { return };
    for site in sites {
        let Kind::Map(keys) = &site.value.kind else { continue };
        let routes = get(keys, "routes").and_then(|e| match &e.value.kind {
            Kind::Seq(items) => Some(items),
            _ => None,
        });
        let in_routes = routes.into_iter().flatten().filter_map(|r| match &r.kind {
            Kind::Map(keys) => get(keys, "tracing"),
            _ => None,
        });
        for e in get(keys, "tracing").into_iter().chain(in_routes) {
            d.err(e.key_pos, "tracing: нет блока tracing верхнего уровня", Some("добавьте tracing: { endpoint: http://127.0.0.1:4318/v1/traces }".into()));
        }
    }
}

/// `off` или `{ sample }` сайта и маршрута.
pub(super) fn decode_trace_use(d: &mut Diags, node: &Node) -> Option<TraceUse> {
    if let Kind::Scalar { .. } = &node.kind {
        if text(d, node)? == "off" {
            return Some(TraceUse::Off);
        }
        d.err(node.pos, "tracing: нужен блок с ключом sample или off", Some("например { sample: 0.01 }".into()));
        return None;
    }
    let entries = fields(d, node, &["sample"])?;
    let sample = required(d, entries, node.pos, "sample")?;
    typed(d, sample, parse_sample).map(TraceUse::Sample)
}

/// `always`, `off` или доля от 0 до 1, в миллионных.
fn parse_sample(s: &str) -> Result<u32, ValueError> {
    match s {
        "always" => return Ok(1_000_000),
        "off" => return Ok(0),
        _ => {}
    }
    match s.parse::<f64>() {
        Ok(share) if (0.0..=1.0).contains(&share) => Ok((share * 1e6).round() as u32),
        _ => Err(ValueError { message: format!("sample: \"{s}\""), hint: Some("always, off или доля от 0 до 1, например 0.1".into()) }),
    }
}

fn parse_endpoint(s: &str) -> Result<TraceEndpoint, ValueError> {
    let wrong = || ValueError { message: format!("неверный адрес коллектора \"{s}\""), hint: Some("например http://127.0.0.1:4318/v1/traces".into()) };
    let (https, rest) = match (s.strip_prefix("http://"), s.strip_prefix("https://")) {
        (Some(rest), _) => (false, rest),
        (_, Some(rest)) => (true, rest),
        _ => return Err(wrong()),
    };
    if !s.bytes().all(|b| (0x21..0x7f).contains(&b)) || s.contains('#') || s.len() > MOST_TEXT {
        return Err(wrong());
    }
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']').ok_or_else(wrong)?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| wrong())?;
            (host, if after.is_empty() { None } else { Some(after.strip_prefix(':').ok_or_else(wrong)?) })
        }
        None => {
            let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
            if !value::is_host_name(host) && host.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(wrong());
            }
            (host, port)
        }
    };
    let port = match port {
        None => {
            if https {
                443
            } else {
                80
            }
        }
        Some(p) => p.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(wrong)?,
    };
    let path = match path {
        "" | "/" => "/v1/traces".to_owned(),
        p if p.starts_with('/') => p.to_owned(),
        _ => return Err(wrong()),
    };
    Ok(TraceEndpoint { https, host: host.to_owned(), port, path })
}

/// A text that goes to the collector: not empty, bounded, without control characters.
fn named_text(d: &mut Diags, node: &Node, what: &str) -> Option<String> {
    let s = text(d, node)?;
    if s.is_empty() || s.len() > MOST_TEXT || s.chars().any(char::is_control) {
        d.err(node.pos, format!("{what}: нужна непустая строка без управляющих символов, не длиннее {MOST_TEXT}"), None);
        return None;
    }
    Some(s.to_owned())
}

fn decode_headers(d: &mut Diags, node: &Node) -> Option<Vec<(String, Secret)>> {
    let entries = block(d, node)?;
    let mut out: Vec<(String, Secret)> = Vec::new();
    let mut seen = Vec::new();
    let mut ok = entries.len() <= MOST_ENTRIES;
    if !ok {
        d.err(node.pos, format!("headers: не больше {MOST_ENTRIES}"), None);
    }
    for e in entries {
        let name = e.key.to_ascii_lowercase();
        if !valid_header_name(&name) {
            d.err(e.key_pos, format!("неверное имя заголовка \"{}\"", e.key), None);
        } else if is_reserved_header(&name) || name == "content-type" {
            d.err(e.key_pos, format!("заголовок {name} пишет сам прокси"), None);
        } else if let Some((_, first)) = seen.iter().find(|(n, _)| *n == name) {
            d.err(e.key_pos, format!("заголовок {name} уже назван"), Some(first_at(*first)));
        } else if let Some(value) = secret(d, &e.value) {
            seen.push((name.clone(), e.key_pos));
            out.push((name, value));
            continue;
        }
        ok = false;
    }
    ok.then_some(out)
}

/// A value, or `env:NAME`. It is never shown in a message.
fn secret(d: &mut Diags, node: &Node) -> Option<Secret> {
    let raw = text(d, node)?;
    let value = match raw.strip_prefix("env:") {
        Some(var) => match std::env::var(var) {
            Ok(v) => v,
            Err(_) => {
                d.err(node.pos, format!("переменная окружения {var} не задана"), None);
                return None;
            }
        },
        None => raw.to_owned(),
    };
    if value.len() > MOST_TEXT || value.chars().any(|c| c.is_control() && c != '\t') {
        d.err(node.pos, format!("значение заголовка: без управляющих символов и не длиннее {MOST_TEXT}"), None);
        return None;
    }
    Some(Secret(value))
}

fn decode_attributes(d: &mut Diags, node: &Node) -> Option<Vec<(String, String)>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    let mut ok = entries.len() <= MOST_ENTRIES;
    if !ok {
        d.err(node.pos, format!("attributes: не больше {MOST_ENTRIES}"), None);
    }
    for e in entries {
        if e.key.is_empty() || e.key.len() > 256 || e.key.chars().any(char::is_control) {
            d.err(e.key_pos, "неверное имя атрибута", None);
        } else if e.key == "service.name" {
            d.err(e.key_pos, "service.name задаётся ключом service", None);
        } else if let Some(value) = named_text(d, &e.value, &e.key) {
            out.push((e.key.clone(), value));
            continue;
        }
        ok = false;
    }
    ok.then_some(out)
}
