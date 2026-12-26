//! Директивы `server` и `default-server`: адреса серверов и их параметры.

use super::server_dns::{self, ServerDns};
use super::server_more::{self, ServerMore};
use super::server_from;
use super::server_proxy::{self, Introduction};
use super::server_socket;
use super::server_tls::{self, ServerTls};
use super::{wrong_section, Ctx, Proxy, place};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use crate::time;
use uniproxy_config::model::{Address, NodeKey, Replicas, ServerSocket, Sni};

/// `healthcheck NAME` of a server: the name, where it was, and after the sections are read the
/// check that the name stands for (with the name it has in our configuration).
#[derive(Debug, Clone)]
pub struct NamedRef {
    pub section: String,
    pub line: usize,
    pub resolved: Option<(String, uniproxy_config::model::HealthCheck)>,
}

/// Параметры сервера. Значения из `default-server` перекрываются параметрами строки `server`.
#[derive(Debug, Clone, Default)]
pub struct ServerParams {
    /// `hash-key`: what the points of the `consistent` ring are made of.
    pub hash_key: Option<NodeKey>,
    /// `non-stick`, `stick`.
    pub non_stick: Option<bool>,
    /// `track [<backend>/]<server>`
    pub track: Option<(Option<String>, String)>,
    /// `redir`
    pub redir: Option<String>,
    /// `id <n>`: the number of the server in its backend (HAProxy `id`).
    pub id: Option<u32>,
    /// `guid <string>`: a name unique in the whole configuration.
    pub guid: Option<String>,
    /// `proto fcgi`: the server speaks FastCGI with the application of its backend.
    pub fcgi: bool,
    pub check: Option<bool>,
    /// `healthcheck NAME`: the section that makes the checks of this server.
    pub named_check: Option<NamedRef>,
    /// `inter`, миллисекунды.
    pub inter: Option<u64>,
    pub fall: Option<u32>,
    pub rise: Option<u32>,
    pub weight: Option<u32>,
    pub backup: Option<bool>,
    /// The PROXY header it gets (see server_proxy).
    pub introduction: Introduction,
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
    /// `ws h1`
    pub websocket_h1: Option<bool>,
    /// `slowstart`, миллисекунды.
    pub slowstart: Option<u64>,
    /// `verify none|required`.
    pub verify: Option<bool>,
    pub ca_file: Option<String>,
    pub sni: Option<Sni>,
    /// `sni-auto`, `no-sni-auto`. `None`: ничего не сказано, как `sni-auto`.
    pub sni_auto: Option<bool>,
    /// Server parameters for checks, the pool and cookies (see server_more).
    pub more: ServerMore,
    /// Name resolution: `resolvers`, `resolve-prefer`, `resolve-net` (see server_dns).
    pub dns: ServerDns,
    /// TLS versions, `verifyhost`, session reuse (see server_tls).
    pub tls: ServerTls,
    /// `source`, `tfo`, `tcp-ut` (see server_socket).
    pub socket: ServerSocket,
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
        let Some((name, args)) = server_from::own_name(args, &p.servers, line, cx) else { return };
        // Those of a `defaults` section stay there: only `srv:NAME/...` finds them.
        if name.is_some() && inherited {
            return;
        }
        let so_far = || match &name {
            Some(name) => p.named_defaults.get(name).cloned().unwrap_or_default(),
            None => p.default_server.clone(),
        };
        let Some((mut params, args)) = server_from::begin(p, args, so_far, line, cx) else { return };
        server_params(&mut params, args, line, cx);
        // HAProxy refuses these in default-server (default_ok 0): a name is for one server.
        for kw in ["id", "guid"] {
            if args.iter().any(|w| w.text == kw) && (kw == "id" && params.id.is_some() || kw == "guid" && params.guid.is_some()) {
                cx.diags.error(line, format!("'{kw}' option is not accepted in default-server sections"));
                return;
            }
        }
        match name {
            Some(name) => drop(p.named_defaults.insert(name, params)),
            None => p.default_server = params,
        }
    }
}

/// `server NAME ADDR [параметры]`.
pub(super) fn server(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let (Some(name), Some(addr_word)) = (args.first(), args.get(1)) else {
        cx.diags.error(line, "server: нужны имя и адрес");
        return;
    };
    let Some((mut params, rest)) = server_from::begin(p, &args[2..], || p.default_server.clone(), line, cx) else { return };
    server_params(&mut params, rest, line, cx);
    let addr = server_addr(&addr_word.text, None, line, cx);
    p.servers.push(Server {
        name: name.text.clone(),
        addr,
        params,
        line,
        replicas: Replicas::One,
    });
}

pub(super) fn server_addr(text: &str, port: Option<u16>, line: usize, cx: &mut Ctx<'_>) -> Option<Address> {
    place::of_server(text, port).map_err(|why| cx.diags.error(line, format!("server: адрес \"{text}\": {why}"))).ok()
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
        if server_proxy::param(&mut params.introduction, opt, args, &mut i, line, cx) {
            continue;
        }
        if server_socket::param(&mut params.socket, opt, args, &mut i, line, cx) {
            continue;
        }
        match opt {
            "check" => params.check = Some(true),
            "healthcheck" => match next_value(args, &mut i) {
                Some(section) => params.named_check = Some(NamedRef { section, line, resolved: None }),
                None => cx.diags.error(line, "healthcheck: нужно имя секции healthcheck"),
            },
            "no-check" => params.check = Some(false),
            "non-stick" => params.non_stick = Some(true),
            "stick" => params.non_stick = Some(false),
            "check-reuse-pool" => params.more.check_reuse = true,
            "no-check-reuse-pool" => params.more.check_reuse = false,
            // The checks keep a connection of their own, and need no name to find it.
            "check-pool-conn-name" => {
                if next_value(args, &mut i).is_none() {
                    cx.diags.error(line, "server: check-pool-conn-name: нужно имя");
                }
            }
            "hash-key" => match next_value(args, &mut i).as_deref().map(uniproxy_config::value::parse_node_key) {
                // `name` is ours, not a word of HAProxy.
                Some(Ok(key)) if key != NodeKey::Name => params.hash_key = Some(key),
                _ => cx.diags.error(line, "server: hash-key: нужно id, id32, guid, addr или addr-port"),
            },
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
                    Some(Ok(0)) => params.maxconn = None, // 0 = no limit in HAProxy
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
            "id" => match next_value(args, &mut i).map(|w| w.parse::<u64>()) {
                Some(Ok(n @ 1..=4_294_967_295)) => params.id = Some(n as u32),
                _ => cx.diags.error(line, "server: id должен быть числом от 1 до 4294967295"),
            },
            "guid" => match next_value(args, &mut i) {
                Some(g) if guid_is_valid(&g) => params.guid = Some(g),
                _ => cx.diags.error(line, "server: guid: от 1 до 127 символов из букв, цифр, '.', ':', '_' и '-'"),
            },
            "npn" | "pool-low-conn" => {
                let _ = next_value(args, &mut i);
                cx.diags.error(line, format!("server: параметр \"{opt}\" не переносится: {}", unsupported_reason(opt)));
            }
            // `h2` insists on what `auto` does with a server that can.
            "ws" => match next_value(args, &mut i).as_deref() {
                Some("auto" | "h2") => params.websocket_h1 = Some(false),
                Some("h1") => params.websocket_h1 = Some(true),
                _ => cx.diags.error(line, "server: ws: ожидалось auto, h1 или h2"),
            },
            "max-reuse" => match next_value(args, &mut i).map(|w| w.parse::<i64>()) {
                Some(Ok(-1)) => params.max_reuse = Some(None),
                Some(Ok(n)) if (0..=i64::from(u32::MAX)).contains(&n) => params.max_reuse = Some(Some(n as u32)),
                _ => cx.diags.error(line, "server: max-reuse должен быть -1 или числом от 0"),
            },
            "proto" => match next_value(args, &mut i).as_deref() {
                Some("h2") => {
                    params.http2 = Some(true);
                    params.fcgi = false;
                }
                Some("h1") => {
                    params.http2 = Some(false);
                    params.fcgi = false;
                }
                Some("fcgi") => params.fcgi = true,
                v => cx.diags.error(line, format!("server: proto {} не переносится: только h1, h2 и fcgi", v.unwrap_or(""))),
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
            "redir" => match next_value(args, &mut i) {
                Some(place) if ["http://", "https://"].iter().any(|s| place.starts_with(s)) => params.redir = Some(place),
                _ => cx.diags.error(line, "server: redir: нужен полный адрес с http:// или https://: с относительным клиент ходил бы по кругу"),
            },
            "track" => match next_value(args, &mut i) {
                Some(of) => {
                    params.track = Some(match of.split_once('/') {
                        Some((back, server)) => (Some(back.to_string()), server.to_string()),
                        None => (None, of),
                    });
                }
                None => cx.diags.error(line, "server: track: нужно имя сервера или <бэкенд>/<сервер>"),
            },
            "from" => {
                i += 1;
                cx.diags.error(line, "server: from может стоять только перед всеми параметрами");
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

/// The syntax of HAProxy's `guid`: 1 to 127 characters of letters, digits, `.`, `:`, `_` and `-`.
pub(super) fn guid_is_valid(g: &str) -> bool {
    (1..=127).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
}

/// Why a parameter that takes a value is not carried over; shown in the error.
fn unsupported_reason(opt: &str) -> &'static str {
    match opt {
        "npn" => "NPN устарел и заменён ALPN; UniProxy NPN не реализует",
        _ => "простаивающие соединения не переходят между потоками, порог не нужен",
    }
}

pub(super) fn next_value(args: &[Word], i: &mut usize) -> Option<String> {
    let v = args.get(*i).map(|w| w.text.clone());
    *i += 1;
    v
}
