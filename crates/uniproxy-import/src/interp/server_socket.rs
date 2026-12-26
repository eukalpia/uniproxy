//! What a configuration says of TCP connections besides the timeouts: `source` of a section and of a
//! server, `tfo`, `tcp-ut`, `cc`, `tcp-md5sig` and `socks4` of a server, `option tcpka`, `clitcpka`, `srvtcpka` with their
//! numbers, and `option nolinger`.

use super::server::next_value;
use super::{Ctx, Proxy, place, valid_header_name, wrong_section};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use crate::time;
use std::time::Duration;
use uniproxy_config::value;
use uniproxy_config::model::{Address, ListenOptions, ServerSocket, Source, TcpKeepAlive, Transparent};

const FRONT: &[Kind] = &[Kind::Defaults, Kind::Frontend, Kind::Listen];
const BACK: &[Kind] = &[Kind::Defaults, Kind::Backend, Kind::Listen];

/// Of one section, for both of its sides.
#[derive(Debug, Clone, Default)]
pub struct SocketOpts {
    source: ServerSocket,
    client: KeepAlive,
    server: KeepAlive,
    nolinger: bool,
    /// `option socket-stats`
    stats: bool,
}

/// The option and its numbers, which do nothing without it.
#[derive(Debug, Clone, Default)]
struct KeepAlive {
    on: bool,
    how: TcpKeepAlive,
}

impl KeepAlive {
    fn wanted(&self) -> Option<TcpKeepAlive> {
        self.on.then(|| self.how.clone())
    }
}

impl SocketOpts {
    /// Of the connections to the servers of the section.
    pub fn to_servers(&self) -> ServerSocket {
        ServerSocket { keepalive: self.server.wanted(), nolinger: self.nolinger, ..self.source.clone() }
    }

    /// Adds what the section says of the connections that a `bind` at `addr` accepts.
    pub fn accepted(&self, addr: &Address, sock: &mut ListenOptions) {
        if !matches!(addr, Address::Unix(_)) {
            sock.keepalive = self.client.wanted();
            sock.nolinger = self.nolinger;
        }
        sock.socket_stats = self.stats;
    }
}

/// `source` and the numbers of keep-alive. `false`: another keyword.
pub(super) fn directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) -> bool {
    let (kw, args) = (d.words[0].text.as_str(), &d.words[1..]);
    if kw == "source" {
        if !wrong_section(p, d, cx, inherited, BACK) {
            // Nothing of an earlier one stays.
            p.sockets.source = ServerSocket::default();
            let mut i = 0;
            source(&mut p.sockets.source, args, &mut i, d.line, cx);
            if let Some(more) = args.get(i) {
                cx.diags.error(d.line, format!("source: неизвестный параметр \"{}\"", more.text));
            }
        }
        return true;
    }
    let (side, what) = match kw.split_once("tcpka-") {
        Some(("cli", what)) => (FRONT, what),
        Some(("srv", what)) => (BACK, what),
        _ => return false,
    };
    if wrong_section(p, d, cx, inherited, side) {
        return true;
    }
    let how = if side == FRONT { &mut p.sockets.client.how } else { &mut p.sockets.server.how };
    let text = args.first().map_or("", |w| w.text.as_str());
    let read = match what {
        "cnt" => count(text, d.line, cx).map(|n| how.count = n),
        "idle" => seconds(text).map(|t| how.idle = t),
        "intvl" => seconds(text).map(|t| how.interval = t),
        _ => return false,
    };
    if let Err(why) = read {
        cx.diags.error(d.line, format!("{kw}: {why}"));
    }
    true
}

/// Zero is what the system does by itself, as in HAProxy.
fn count(text: &str, line: usize, cx: &mut Ctx<'_>) -> Result<Option<u32>, String> {
    let n: u32 = text.parse().map_err(|_| format!("ожидалось целое число, получено \"{text}\""))?;
    if n > 100 {
        cx.diags.warn(line, format!("tcpka-cnt {n}: UniProxy принимает до 100, взято 100"));
    }
    Ok((n > 0).then_some(n.min(100)))
}

/// Whole seconds, rounded up; a number without a unit is seconds here.
fn seconds(text: &str) -> Result<Option<Duration>, String> {
    let ms = time::parse_ms_or_none(&time::in_seconds(text))?;
    Ok(ms.map(|ms| Duration::from_secs(ms.div_ceil(1000))))
}

/// `option tcpka`, `clitcpka`, `srvtcpka` and `nolinger`. `false`: another option.
pub(super) fn option(p: &mut Proxy, name: &str, line: usize, cx: &mut Ctx<'_>, inherited: bool, negated: bool) -> bool {
    let (client, server) = match name {
        "tcpka" => (true, true),
        "clitcpka" => (true, false),
        "srvtcpka" => (false, true),
        "nolinger" => {
            p.sockets.nolinger = !negated;
            return true;
        }
        "socket-stats" => {
            p.sockets.stats = !negated;
            return true;
        }
        _ => return false,
    };
    let works = (client && FRONT.contains(&p.kind)) || (server && BACK.contains(&p.kind));
    if !works && !inherited && !negated {
        cx.diags.warn(line, format!("option {name} в секции {} не действует, как и в HAProxy", p.kind_name()));
    }
    for (this, side) in [(client, &mut p.sockets.client), (server, &mut p.sockets.server)] {
        if this {
            side.on = !negated;
        }
    }
    true
}

/// The parameters of a `server` line. `false`: another one.
pub(super) fn param(s: &mut ServerSocket, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "source" => source(s, args, i, line, cx),
        "namespace" => match next_value(args, i).as_deref() {
            Some("*") => cx.diags.error(line, "server: namespace *: пространство имён из заголовка PROXY не берётся, назовите его"),
            Some(name) => s.namespace = Some(name.to_owned()),
            None => cx.diags.error(line, "server: namespace: нужно имя"),
        },
        "tfo" => s.tfo = true,
        "no-tfo" => s.tfo = false,
        "cc" => match value::parse_congestion(&next_value(args, i).unwrap_or_default()) {
            Ok(name) => s.congestion_control = Some(name),
            Err(e) => cx.diags.error(line, format!("server: cc: {}", e.message)),
        },
        "tcp-md5sig" => match value::parse_md5(&next_value(args, i).unwrap_or_default()) {
            Ok(password) => s.tcp_md5 = Some(password),
            Err(e) => cx.diags.error(line, format!("server: tcp-md5sig: {}", e.message)),
        },
        "socks4" => {
            let text = next_value(args, i).unwrap_or_default();
            match place::of_source(&text) {
                Ok(Source { addr, ports: None }) if addr.port() != 0 && !addr.ip().is_unspecified() => s.socks4 = Some(addr),
                _ => cx.diags.error(line, format!("server: socks4 \"{text}\": нужен IP-адрес с портом")),
            }
        }
        "tcp-ut" => match next_value(args, i).as_deref().map(time::parse_ms) {
            Some(Ok(ms)) => s.tcp_user_timeout = Some(Duration::from_millis(ms)),
            Some(Err(e)) => cx.diags.error(line, format!("server: tcp-ut: {e}")),
            None => cx.diags.error(line, "server: tcp-ut: нужна длительность"),
        },
        _ => return false,
    }
    true
}

/// `<addr>[:<port>[-<port>]] [usesrc ...] [interface <name>]`, from `args[*i]` on, as far as the
/// words belong to it.
fn source(s: &mut ServerSocket, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) {
    // A `source` clause replaces any earlier `source` / `usesrc` / `interface` (e.g. from `default-server`).
    s.source = None;
    s.transparent = None;
    s.interface = None;
    let Some(addr) = next_value(args, i) else {
        cx.diags.error(line, "source: нужен адрес");
        return;
    };
    match place::of_source(&addr) {
        Ok(addr) => s.source = Some(addr),
        Err(why) => cx.diags.error(line, format!("source {addr}: {why}")),
    }
    while let Some(word) = args.get(*i).filter(|w| w.is("usesrc") || w.is("interface")) {
        *i += 1;
        let Some(value) = next_value(args, i) else {
            cx.diags.error(line, format!("source: {} без значения", word.text));
            return;
        };
        if word.is("interface") {
            s.interface = Some(value);
            continue;
        }
        match transparent(&value) {
            Ok(t) => s.transparent = Some(t),
            Err(why) => cx.diags.error(line, format!("source: usesrc {value}: {why}")),
        }
    }
    // The system chooses the address anyway: the rest says all.
    if (s.transparent.is_some() || s.interface.is_some()) && s.source.is_some_and(is_any) {
        s.source = None;
    }
}

fn is_any(s: Source) -> bool {
    s.addr.ip().is_unspecified() && s.addr.port() == 0 && s.ports.is_none()
}

fn transparent(text: &str) -> Result<Transparent, String> {
    match text {
        "client" => return Ok(Transparent::Client),
        "clientip" => return Ok(Transparent::ClientIp),
        _ => {}
    }
    let Some(header) = text.strip_prefix("hdr_ip(") else {
        let Source { addr, ports: None } = place::of_source(text)? else { return Err("диапазон портов здесь не бывает".into()) };
        return Ok(Transparent::Address(addr));
    };
    let header = header.split(')').next().unwrap_or_default();
    let (name, nth) = header.split_once(',').unwrap_or((header, "-1"));
    let (name, nth) = (name.trim(), nth.trim());
    if !valid_header_name(name) {
        return Err(format!("\"{name}\" — не имя заголовка"));
    }
    match nth.parse::<i32>() {
        // More than HAProxy remembers of a header.
        Ok(n) if n < -10 => Err("номер с конца не меньше -10".into()),
        // HAProxy then refuses every connection.
        Ok(0) => Err("номер 0 выключает соединения с сервером".into()),
        Ok(n) => Ok(Transparent::Format(format!("%[req.hdr_ip({name},{n})]"))),
        Err(_) => Err(format!("\"{nth}\" — не номер значения")),
    }
}
