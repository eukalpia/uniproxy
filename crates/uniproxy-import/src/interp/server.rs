//! Директивы `server` и `default-server`: адреса серверов и их параметры.

use super::server_dns::{self, ServerDns};
use super::server_more::{self, ServerMore};
use super::server_tls::{self, ServerTls};
use super::{wrong_section, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use crate::time;
use uniproxy_config::model::{Address, ProxyProtocol, Replicas};
use uniproxy_config::value::parse_address;

/// Параметры сервера. Значения из `default-server` перекрываются параметрами строки `server`.
#[derive(Debug, Clone, Default)]
pub struct ServerParams {
    pub check: Option<bool>,
    /// `inter`, миллисекунды.
    pub inter: Option<u64>,
    pub fall: Option<u32>,
    pub rise: Option<u32>,
    pub weight: Option<u32>,
    pub backup: Option<bool>,
    /// `send-proxy` (v1) and `send-proxy-v2` (v2) are separate flags in HAProxy, and v2 wins when
    /// both are set: see [`ServerParams::send_proxy`].
    pub pp_v1: Option<bool>,
    pub pp_v2: Option<bool>,
    pub disabled: Option<bool>,
    /// `maxconn` сервера.
    pub maxconn: Option<u32>,
    pub maxqueue: Option<u32>,
    /// `ssl`: TLS к серверу.
    pub ssl: Option<bool>,
    /// `proto h2`, or `alpn` with `h2` in it: HTTP/2 to the server.
    pub http2: Option<bool>,
    /// `max-reuse`: `Some(None)` is `-1`, no limit.
    pub max_reuse: Option<Option<u32>>,
    /// `slowstart`, миллисекунды.
    pub slowstart: Option<u64>,
    /// `verify none|required`.
    pub verify: Option<bool>,
    pub ca_file: Option<String>,
    /// `sni str(<имя>)` — только постоянное имя.
    pub sni: Option<String>,
    /// Server parameters for checks, the pool and cookies (see server_more).
    pub more: ServerMore,
    /// Name resolution: `resolvers`, `resolve-prefer`, `resolve-net` (see server_dns).
    pub dns: ServerDns,
    /// TLS versions, `verifyhost`, session reuse (see server_tls).
    pub tls: ServerTls,
}

impl ServerParams {
    /// The PROXY header the server gets: v2 if its flag is set, otherwise v1, as HAProxy chooses.
    pub fn send_proxy(&self) -> ProxyProtocol {
        if self.pp_v2 == Some(true) {
            ProxyProtocol::V2
        } else if self.pp_v1 == Some(true) {
            ProxyProtocol::V1
        } else {
            ProxyProtocol::Off
        }
    }
}

#[derive(Debug, Clone)]
pub struct Server {
    pub name: String,
    /// `None`, если адрес не разобран (ошибка уже выдана).
    pub addr: Option<Address>,
    pub params: ServerParams,
    pub line: usize,
    /// How many servers this line stands for: one, or the places of a `server-template`.
    pub replicas: Replicas,
}

pub(super) fn default_server(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    let line = d.line;
    if !wrong_section(
        p,
        d,
        cx,
        inherited,
        &[Kind::Defaults, Kind::Backend, Kind::Listen],
    ) {
        let mut params = p.default_server.clone();
        server_params(&mut params, args, line, cx);
        p.default_server = params;
    }
}

/// `server NAME ADDR [параметры]`.
pub(super) fn server(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let (Some(name), Some(addr_word)) = (args.first(), args.get(1)) else {
        cx.diags.error(line, "server: нужны имя и адрес");
        return;
    };
    let mut params = p.default_server.clone();
    server_params(&mut params, &args[2..], line, cx);
    let addr = resolve_server_addr(&addr_word.text, None, line, cx);
    p.servers.push(Server {
        name: name.text.clone(),
        addr,
        params,
        line,
        replicas: Replicas::One,
    });
}

pub(super) fn resolve_server_addr(
    text: &str,
    port: Option<u16>,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<Address> {
    if let Some(path) = text.strip_prefix("unix@") {
        if path.starts_with('/') {
            return Some(Address::Unix(path.into()));
        }
        cx.diags
            .error(line, format!("server: адрес \"{text}\" не поддерживается"));
        return None;
    }
    let has_port = if text.starts_with('[') {
        text.contains("]:")
    } else {
        text.contains(':')
    };
    let full = match (has_port, port) {
        (true, _) => text.to_string(),
        (false, Some(p)) => format!("{text}:{p}"),
        (false, None) => {
            cx.diags.error(
                line,
                format!("server: у адреса \"{text}\" нет порта: укажите host:port"),
            );
            return None;
        }
    };
    match parse_address(&full) {
        Ok(Address::Any { .. }) => {
            cx.diags.error(
                line,
                format!("server: \":порт\" не подходит для сервера, нужен хост: \"{text}\""),
            );
            None
        }
        Ok(addr) => Some(addr),
        Err(e) => {
            cx.diags.error(
                line,
                format!("server: адрес \"{text}\" не разобран: {}", e.message),
            );
            None
        }
    }
}

pub(super) fn server_params(params: &mut ServerParams, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        if server_more::param(&mut params.more, opt, args, &mut i, line, cx) {
            continue;
        }
        if server_dns::param(&mut params.dns, opt, args, &mut i, line, cx) {
            continue;
        }
        if server_tls::param(params, opt, args, &mut i, line, cx) {
            continue;
        }
        match opt {
            "check" => params.check = Some(true),
            "no-check" => params.check = Some(false),
            "inter" => match next_value(args, &mut i).map(|v| time::parse_ms(&v)) {
                Some(Ok(ms)) => params.inter = Some(ms),
                Some(Err(e)) => {
                    cx.diags.error(line, format!("inter: {e}"));
                }
                None => {
                    cx.diags.error(line, "inter: нужна длительность");
                }
            },
            "fall" | "rise" | "weight" => server_number(params, opt, args, &mut i, line, cx),
            "backup" => params.backup = Some(true),
            "no-backup" => params.backup = Some(false),
            "send-proxy" => params.pp_v1 = Some(true),
            "no-send-proxy" => params.pp_v1 = Some(false),
            "send-proxy-v2" => params.pp_v2 = Some(true),
            // HAProxy clears the v2 flag for these too, so they undo the v2 header as well.
            "no-send-proxy-v2" | "no-send-proxy-v2-ssl" | "no-send-proxy-v2-ssl-cn" => params.pp_v2 = Some(false),
            "disabled" => params.disabled = Some(true),
            "enabled" => params.disabled = Some(false),
            "maxqueue" => match next_value(args, &mut i).map(|w| w.parse::<u32>()) {
                Some(Ok(n)) if n <= 10_000_000 => params.maxqueue = Some(n),
                _ => cx
                    .diags
                    .error(line, "server: maxqueue должен быть числом от 0 до 10000000"),
            },
            "maxconn" => {
                match next_value(args, &mut i).map(|w| w.parse::<u32>()) {
                    Some(Ok(0)) => {} // 0 = no limit in HAProxy
                    Some(Ok(n)) if n <= 10_000_000 => params.maxconn = Some(n),
                    _ => cx
                        .diags
                        .error(line, "server: maxconn должен быть числом от 0 до 10000000"),
                }
            }
            "slowstart" => match next_value(args, &mut i).as_deref().map(time::parse_ms) {
                Some(Ok(ms)) => params.slowstart = Some(ms),
                _ => cx.diags.error(line, "server: slowstart: неверное время"),
            },
            "id" | "guid" | "npn" | "pool-low-conn" | "pool-conn-name" | "ws" => {
                let _ = next_value(args, &mut i);
                cx.diags.error(line, format!("server: параметр \"{opt}\" не переносится: {}", unsupported_reason(opt)));
            }
            "max-reuse" => match next_value(args, &mut i).map(|w| w.parse::<i64>()) {
                Some(Ok(-1)) => params.max_reuse = Some(None),
                Some(Ok(n)) if (0..=i64::from(u32::MAX)).contains(&n) => params.max_reuse = Some(Some(n as u32)),
                _ => cx.diags.error(line, "server: max-reuse должен быть -1 или числом от 0"),
            },
            "proto" => match next_value(args, &mut i).as_deref() {
                Some("h2") => params.http2 = Some(true),
                Some("h1") => params.http2 = Some(false),
                v => cx.diags.error(line, format!("server: proto {} не переносится: только h1 и h2", v.unwrap_or(""))),
            },
            "alpn" => {
                let list = next_value(args, &mut i).unwrap_or_default();
                let mut h2 = false;
                for name in list.split(',') {
                    match name {
                        "h2" => h2 = true,
                        "http/1.1" => {}
                        _ => cx.diags.error(line, format!("server: alpn \"{name}\" не переносится: только h2 и http/1.1")),
                    }
                }
                params.http2 = Some(h2);
            }
            "track" | "source" | "redir" | "check-port" | "check-proto" | "check-alpn" | "socks4" => {
                if matches!(
                    opt,
                    "track" | "redir" | "source" | "check-port" | "check-proto" | "check-alpn" | "socks4"
                ) {
                    i += 1;
                }
                cx.diags
                    .error(line, format!("server: параметр \"{opt}\" не переносится"));
            }
            other => {
                cx.diags
                    .error(line, format!("server: неизвестный параметр \"{other}\""));
            }
        }
    }
}

fn server_number(params: &mut ServerParams, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) {
    let Some(v) = next_value(args, i) else {
        cx.diags.error(line, format!("{opt}: нужно число"));
        return;
    };
    match opt {
        "fall" | "rise" => match v.parse::<u32>() {
            Ok(n) if n >= 1 => {
                if opt == "fall" {
                    params.fall = Some(n);
                } else {
                    params.rise = Some(n);
                }
            }
            _ => {
                cx.diags.error(
                    line,
                    format!("{opt}: ожидалось число не меньше 1, получено \"{v}\""),
                );
            }
        },
        "weight" => match v.parse::<u32>() {
            Ok(n) => params.weight = Some(n),
            Err(_) => {
                cx.diags
                    .error(line, format!("weight: ожидалось число, получено \"{v}\""));
            }
        },
        _ => {}
    }
}

/// Why a parameter that takes a value is not carried over; shown in the error.
fn unsupported_reason(opt: &str) -> &'static str {
    match opt {
        "id" => "серверы UniProxy адресуются именами; хеш по id (hash-key id) не повторяется",
        "guid" => "глобальных идентификаторов серверов нет",
        "npn" => "NPN устарел и заменён ALPN; UniProxy NPN не реализует",
        "pool-low-conn" => "простаивающие соединения не переходят между потоками, порог не нужен",
        "pool-conn-name" => "соединения группируются по адресу и имени TLS; свою группу задать нельзя",
        _ => "UniProxy переносит websocket только через HTTP/1.1 Upgrade, выбрать протокол нельзя",
    }
}

pub(super) fn next_value(args: &[Word], i: &mut usize) -> Option<String> {
    let v = args.get(*i).map(|w| w.text.clone());
    *i += 1;
    v
}
