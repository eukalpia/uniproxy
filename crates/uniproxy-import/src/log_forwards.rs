//! Секции `log-forward NAME` (HAProxy `log-forward`): приём syslog и пересылка в цели журнала.
//! Сами цели проверяет `rings::check_log_refs` и конфиг; здесь разбор директив секции.

use std::fmt::Write;

use crate::diag::Diags;
use crate::emit::quote;
use crate::interp::{Ctx, place};
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};
use crate::time;
use uniproxy_config::model::Address;

const MAX_BINDS: usize = 16;
const MAX_MAXCONN: u64 = 100_000;

/// Секция `log-forward`, как она пойдёт в YAML `log_forwards:`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardOut {
    pub name: String,
    pub line: usize,
    pub bind: Vec<String>,
    pub dgram_bind: Vec<String>,
    pub global: bool,
    pub targets: Vec<String>,
    pub maxconn: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub assume_ntf: bool,
    pub dont_parse: bool,
    /// `option host`, если задан.
    pub host: Option<String>,
}

pub(crate) fn build(sections: &[Section], cx: &mut Ctx<'_>) -> Vec<ForwardOut> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::LogForward) {
        let Some(name) = s.name.clone() else {
            cx.diags.error(s.line, "секция log-forward без имени");
            continue;
        };
        let mut f = ForwardOut { name, line: s.line, ..ForwardOut::default() };
        for d in &s.body {
            directive(&mut f, d, cx);
        }
        if f.bind.is_empty() && f.dgram_bind.is_empty() {
            cx.diags.error(s.line, format!("log-forward {}: нет ни bind, ни dgram-bind — некого слушать", f.name));
            continue;
        }
        if f.targets.is_empty() && !f.global {
            cx.diags.error(s.line, format!("log-forward {}: нет ни log, ни log global — пересылать некуда", f.name));
            continue;
        }
        out.push(f);
    }
    out
}

fn directive(f: &mut ForwardOut, d: &Directive, cx: &mut Ctx<'_>) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;
    match kw {
        "bind" | "dgram-bind" => return address(f, kw, args, line, cx),
        _ => {}
    }
    let diags = &mut *cx.diags;
    match kw {
        "log" => {
            if args.is_empty() {
                diags.error(line, "log: нужна цель");
            } else if args.len() == 1 && args[0].is("global") {
                f.global = true;
            } else {
                f.targets.push(args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" "));
            }
        }
        "maxconn" => match args {
            [n] if n.text.bytes().all(|b| b.is_ascii_digit()) && !n.text.is_empty() => {
                let v: u64 = n.text.parse().unwrap_or(u64::MAX);
                let clamped = v.clamp(1, MAX_MAXCONN);
                if clamped != v {
                    diags.warn(line, format!("maxconn {v} вне пределов UniProxy: взято {clamped}"));
                }
                f.maxconn = Some(clamped);
            }
            _ => diags.error(line, "maxconn: нужно число соединений"),
        },
        "timeout" => match args {
            [which, t] if which.is("client") => match time::parse_ms(&t.text) {
                Ok(ms) => f.timeout_ms = Some(ms),
                Err(e) => diags.error(line, format!("timeout client: {e}")),
            },
            _ => diags.error(line, "в log-forward поддержан только timeout client"),
        },
        "backlog" => diags.warn(line, "backlog не переносится: очередь принятия задаёт система, UniProxy её не меняет"),
        "option" => option(f, args, line, diags),
        other => diags.error(line, format!("директива \"{other}\" не допускается в секции log-forward")),
    }
}

/// `bind` и `dgram-bind`: адреса через запятую, как у `bind` в `frontend`.
fn address(f: &mut ForwardOut, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [addrs] = args else {
        cx.diags.error(line, format!("{kw}: нужен адрес; параметры не переносятся"));
        return;
    };
    let datagrams = kw == "dgram-bind";
    for part in addrs.text.split(',') {
        let addr = match place::of_bind(&if datagrams { of_udp(part) } else { part.to_string() }, &cx.unix_bind) {
            Ok(Address::Unix(_)) if datagrams => Err("датаграммы принимаются только по UDP".to_string()),
            Ok(Address::Name { .. }) => Err("нужен IP-адрес, а не имя".to_string()),
            read => read,
        };
        let list = if datagrams { &mut f.dgram_bind } else { &mut f.bind };
        match addr {
            Err(why) => cx.diags.error(line, format!("{kw}: адрес \"{part}\" не поддерживается: {why}")),
            Ok(addr) if list.contains(&addr.to_string()) => cx.diags.error(line, format!("{kw}: адрес {part} уже есть в этой секции")),
            Ok(_) if list.len() == MAX_BINDS => return cx.diags.error(line, format!("больше {MAX_BINDS} адресов {kw}")),
            Ok(addr) => list.push(addr.to_string()),
        }
    }
}

/// `udp@`, `udp4@` и `udp6@` — то же, что `ip@`, `ipv4@` и `ipv6@`: датаграммы ждёт и так.
fn of_udp(text: &str) -> String {
    match text.split_once('@') {
        Some(("udp", at)) => at.to_string(),
        Some(("udp4", at)) => format!("ipv4@{at}"),
        Some(("udp6", at)) => format!("ipv6@{at}"),
        _ => text.to_string(),
    }
}

fn option(f: &mut ForwardOut, args: &[Word], line: usize, diags: &mut Diags) {
    match args.first().map(|w| w.text.as_str()) {
        Some("assume-rfc6587-ntf") if args.len() == 1 => f.assume_ntf = true,
        Some("dont-parse-log") if args.len() == 1 => f.dont_parse = true,
        Some("host") => match args {
            [_, how] if ["replace", "fill", "keep", "append"].iter().any(|k| how.is(k)) => f.host = Some(how.text.clone()),
            _ => diags.error(line, "option host: нужно одно из replace, fill, keep, append"),
        },
        Some(other) => diags.error(line, format!("option \"{other}\" не допускается в секции log-forward")),
        None => diags.error(line, "option: нужно имя опции"),
    }
}

/// The YAML `log_forwards:` block, or nothing when there are none.
pub fn render(forwards: &[ForwardOut]) -> String {
    let mut out = String::new();
    if forwards.is_empty() {
        return out;
    }
    let _ = writeln!(out, "log_forwards:");
    for f in forwards {
        let _ = writeln!(out, "  {}:", quote(&f.name));
        if !f.bind.is_empty() {
            let _ = writeln!(out, "    bind: [{}]", f.bind.iter().map(|a| quote(a)).collect::<Vec<_>>().join(", "));
        }
        if !f.dgram_bind.is_empty() {
            let _ = writeln!(out, "    dgram_bind: [{}]", f.dgram_bind.iter().map(|a| quote(a)).collect::<Vec<_>>().join(", "));
        }
        if !f.targets.is_empty() {
            let _ = writeln!(out, "    log: [{}]", f.targets.iter().map(|t| quote(t)).collect::<Vec<_>>().join(", "));
        }
        if f.global {
            let _ = writeln!(out, "    global: true");
        }
        if let Some(n) = f.maxconn {
            let _ = writeln!(out, "    maxconn: {n}");
        }
        if let Some(ms) = f.timeout_ms {
            let _ = writeln!(out, "    timeout_client: {}", quote(&time::format_ms(ms)));
        }
        if f.assume_ntf {
            let _ = writeln!(out, "    assume_rfc6587_ntf: true");
        }
        if f.dont_parse {
            let _ = writeln!(out, "    dont_parse_log: true");
        }
        if let Some(how) = &f.host {
            let _ = writeln!(out, "    host: {how}");
        }
    }
    out
}
