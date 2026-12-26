//! `server_socket: { source, transparent, interface, keepalive, nolinger, tcp_user_timeout, tfo,
//! congestion_control, tcp_md5, socks4 }` маршрута и TCP-листенера и `socket` сервера.

use std::net::{IpAddr, SocketAddr};

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value::{self, ValueError};

use super::listen_opts::{decode_keepalive, parse_interface, parse_namespace};
use super::util::{bool_value, fields, get, typed};

const KEYS: &[&str] = &["source", "transparent", "interface", "namespace", "keepalive", "nolinger", "tcp_user_timeout", "tfo", "congestion_control", "tcp_md5", "socks4"];

/// `server_socket` среди ключей маршрута или листенера.
pub(super) fn of_route(d: &mut Diags, entries: &[Entry]) -> Option<ServerSocket> {
    match get(entries, "server_socket") {
        Some(e) => decode_server_socket(d, &e.value, ServerSocket::default()),
        None => Some(ServerSocket::default()),
    }
}

/// Чего блок не называет, то как в `base`.
pub(super) fn decode_server_socket(d: &mut Diags, node: &Node, base: ServerSocket) -> Option<ServerSocket> {
    let entries = fields(d, node, KEYS)?;
    let mut s = base;
    let mut ok = true;
    macro_rules! take {
        ($key:literal, $slot:expr, $decode:expr) => {
            if let Some(e) = get(entries, $key) {
                match $decode(d, &e.value) {
                    Some(v) => $slot = v,
                    None => ok = false,
                }
            }
        };
    }
    take!("source", s.source, |d, n| typed(d, n, parse_source).map(Some));
    take!("transparent", s.transparent, |d, n| typed(d, n, parse_transparent));
    take!("interface", s.interface, |d, n| typed(d, n, parse_interface).map(Some));
    take!("namespace", s.namespace, |d, n| typed(d, n, parse_namespace).map(Some));
    take!("keepalive", s.keepalive, decode_keepalive);
    take!("nolinger", s.nolinger, bool_value);
    take!("tcp_user_timeout", s.tcp_user_timeout, |d, n| typed(d, n, value::parse_duration).map(Some));
    take!("tfo", s.tfo, bool_value);
    take!("congestion_control", s.congestion_control, |d, n| typed(d, n, value::parse_congestion).map(Some));
    take!("tcp_md5", s.tcp_md5, |d, n| typed(d, n, value::parse_md5).map(Some));
    take!("socks4", s.socks4, |d, n| typed(d, n, parse_socks4));
    ok.then_some(s)
}

/// `off`, чтобы сервер был доступен напрямую, хотя маршрут говорит иначе.
fn parse_socks4(s: &str) -> Result<Option<SocketAddr>, ValueError> {
    if s == "off" {
        return Ok(None);
    }
    s.parse().ok().filter(|a: &SocketAddr| a.port() != 0 && !a.ip().is_unspecified()).map(Some).ok_or_else(|| ValueError {
        message: format!("socks4: ожидался IP-адрес с портом или off, а не \"{s}\""),
        hint: Some("например: 127.0.0.1:1080".into()),
    })
}

/// `10.0.0.5`, `10.0.0.5:4000`, `10.0.0.5:10000-20000`; у IPv6 с портом скобки.
fn parse_source(s: &str) -> Result<Source, ValueError> {
    let wrong = || ValueError {
        message: format!("source должен быть IP-адресом, с портом, с диапазоном портов или без них: \"{s}\""),
        hint: Some("например: 10.0.0.5, 10.0.0.5:4000 или 10.0.0.5:10000-20000".into()),
    };
    if let Some(addr) = parse_ip_and_port(s) {
        return Ok(Source { addr, ports: None });
    }
    let (first, last) = s.rsplit_once('-').ok_or_else(wrong)?;
    let first: SocketAddr = first.parse().map_err(|_| wrong())?;
    let last: u16 = last.parse().map_err(|_| wrong())?;
    if first.port() == 0 || last < first.port() {
        return Err(wrong());
    }
    Ok(Source { addr: SocketAddr::new(first.ip(), 0), ports: Some((first.port(), last)) })
}

/// Адрес с портом или без: без него порт 0.
fn parse_ip_and_port(s: &str) -> Option<SocketAddr> {
    s.parse().ok().or_else(|| Some(SocketAddr::new(s.parse::<IpAddr>().ok()?, 0)))
}

fn parse_transparent(s: &str) -> Result<Option<Transparent>, ValueError> {
    Ok(Some(match s {
        "off" => return Ok(None),
        "client" => Transparent::Client,
        "clientip" => Transparent::ClientIp,
        s if s.contains("%[") => Transparent::Format(s.to_owned()),
        s => Transparent::Address(parse_ip_and_port(s).filter(|a| !a.ip().is_unspecified() && !a.ip().is_multicast()).ok_or_else(|| ValueError {
            message: format!("transparent: ожидалось clientip, client, off, IP-адрес или формат с %[…], а не \"{s}\""),
            hint: Some("например: clientip или \"%[req.hdr_ip(x-forwarded-for,-1)]\"".into()),
        })?),
    }))
}
