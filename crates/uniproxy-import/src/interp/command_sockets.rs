//! `stats socket`, `stats timeout` and `stats maxconn` of the global section: `listen.command_sockets`.

use uniproxy_config::model::{AccessLevel, Address, CommandSocket, SeverityOutput};

use super::Ctx;
use super::bind_opts::{self, BindExtra};
use super::logging::GlobalOpts;
use super::place;
use crate::lexer::Word;
use crate::time;

/// What the `stats` lines of the global section say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub sockets: Vec<CommandSocket>,
    /// `stats timeout`, in milliseconds.
    pub timeout: Option<u64>,
}

/// The arguments of `stats` in the global section.
pub fn global(g: &mut GlobalOpts, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args.first().map(|w| w.text.as_str()) {
        Some("socket") => {
            if let Some(socket) = socket(g, &args[1..], line, cx)
                && let Some(other) = g.stats.sockets.iter().find(|s| s.address.overlaps(&socket.address))
            {
                cx.diags.error(line, format!("stats socket {}: этот адрес уже занят сокетом {}", socket.address, other.address));
            }
        }
        Some("timeout") => match args.get(1).map(|w| time::parse_ms(&w.text)) {
            Some(Ok(ms @ 1..)) => g.stats.timeout = Some(ms),
            _ => cx.diags.error(line, "stats timeout: нужно время больше нуля"),
        },
        Some("maxconn") => match args.get(1).map(|w| w.text.parse::<u32>()) {
            Some(Ok(1..)) => cx.diags.warn(line, "stats maxconn не переносится: UniProxy держит до 64 соединений сокетов команд, а когда мест нет, уступает то, что молчит дольше всех"),
            _ => cx.diags.error(line, "stats maxconn: нужно число больше нуля"),
        },
        Some("calculate-max-counters") => cx.diags.warn(line, "stats calculate-max-counters не переносится: максимумы ничего не стоят и считаются всегда"),
        other => cx.diags.error(line, format!("stats {}: в секции global бывают socket, timeout, maxconn и calculate-max-counters", other.unwrap_or_default())),
    }
}

/// `ADDR [params]`. Puts the sockets into `g`; gives one that is there already, which is an error.
fn socket(g: &mut GlobalOpts, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<CommandSocket> {
    let Some(first) = args.first() else {
        cx.diags.error(line, "stats socket: нужен адрес или путь");
        return None;
    };
    let mut level = AccessLevel::default();
    let mut severity_output = SeverityOutput::default();
    let mut extra = BindExtra::default();
    let mut i = 1;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        let word = args.get(i).map(|w| w.text.as_str());
        match opt {
            "level" => {
                i += 1;
                level = match word {
                    Some("user") => AccessLevel::User,
                    Some("operator") => AccessLevel::Operator,
                    Some("admin") => AccessLevel::Admin,
                    _ => {
                        cx.diags.error(line, "stats socket level: нужно user, operator или admin");
                        return None;
                    }
                };
            }
            "severity-output" => {
                i += 1;
                severity_output = match word {
                    Some("none") => SeverityOutput::None,
                    Some("number") => SeverityOutput::Number,
                    Some("string") => SeverityOutput::String,
                    _ => {
                        cx.diags.error(line, "stats socket severity-output: нужно none, number или string");
                        return None;
                    }
                };
            }
            "expose-fd" => {
                i += 1;
                // (Nothing is lost: the ports stay open through a reload without anybody asking for them.)
                if word != Some("listeners") {
                    cx.diags.error(line, "stats socket expose-fd: нужно listeners");
                }
            }
            "process" | "thread" | "nice" | "name" | "id" | "guid-prefix" | "label" | "namespace" | "shards" => {
                i += 1;
                cx.diags.warn(line, format!("stats socket: параметр {opt} не переносится: сокеты команд обслуживает один поток, и в статистике их нет"));
            }
            "ssl" | "crt" | "verify" | "ca-file" | "crl-file" | "accept-proxy" => {
                cx.diags.error(line, format!("stats socket: {opt} не переносится: у сокетов команд нет TLS и заголовка PROXY, и без них адрес был бы открыт иначе, чем вы написали. С TLS команды принимает listen.admin (POST /api)"));
                return None;
            }
            _ if bind_opts::option(&mut extra, opt, args, &mut i, line, cx) => {}
            _ => {
                cx.diags.error(line, format!("stats socket: неизвестный параметр \"{opt}\""));
                return None;
            }
        }
    }
    let mut taken = None;
    for part in first.text.split(',') {
        let address = match place::of_bind(part, &g.unix_bind) {
            Ok(address @ (Address::Any { .. } | Address::Ip(_) | Address::Unix(_))) => address,
            Ok(other) => {
                cx.diags.error(line, format!("stats socket: адрес \"{other}\" не переносится: нужен IP, порт или путь"));
                continue;
            }
            Err(why) => {
                cx.diags.error(line, format!("stats socket: адрес \"{part}\" не переносится: {why}"));
                continue;
            }
        };
        let opts = extra.for_socket(&address, line, cx).sock;
        let insecure = match &address {
            Address::Unix(_) => false,
            Address::Ip(a) => !a.ip().to_canonical().is_loopback(),
            _ => true,
        };
        if insecure {
            cx.diags.warn(
                line,
                format!("stats socket {address}: команды примут от любого, кто дойдёт до этого порта, без пароля и шифрования, как и в HAProxy (insecure: true). Лучше unix-сокет, 127.0.0.1 или token"),
            );
        }
        let socket = CommandSocket { address, opts, level, severity_output, token: None, insecure };
        if g.stats.sockets.iter().any(|s| s.address.overlaps(&socket.address)) {
            taken = Some(socket);
        } else {
            g.stats.sockets.push(socket);
        }
    }
    taken
}

/// Once the whole global section has been read: what `unix-bind` says counts wherever it stands.
pub fn finish(g: &mut GlobalOpts) {
    let unix = g.unix_bind.clone();
    for s in &mut g.stats.sockets {
        if matches!(&s.address, Address::Unix(a) if a.path().is_some()) {
            unix.complete(&mut s.opts);
        }
    }
}
