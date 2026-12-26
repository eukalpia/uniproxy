//! Секции `ring NAME` (HAProxy `ring`): буферы журнала с серверами, которым они пересылаются.
//! `backing-file` не переносится. `log ring@NAME` проверяется здесь, чтобы ошибка стояла на строке
//! исходного файла.

use std::fmt::Write;

use crate::diag::Diags;
use crate::emit::quote;
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};
use crate::time;
use uniproxy_config::model::RingDef;

/// Наибольший размер буфера, который переносится: больше тратит память без пользы.
const MAX_SIZE: u64 = 1 << 30;
const MIN_MAXLEN: u64 = 80;
const MAX_MAXLEN: u64 = 65535;
const FORMATS: &[&str] = &["iso", "local", "raw", "rfc3164", "rfc5424", "short", "priority", "timed"];

/// Буфер журнала, как он записан в YAML `rings:`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RingOut {
    pub name: String,
    pub line: usize,
    pub description: Option<String>,
    pub format: Option<&'static str>,
    pub maxlen: Option<u64>,
    pub size: u64,
    pub connect_ms: Option<u64>,
    pub server_ms: Option<u64>,
    pub servers: Vec<ServerOut>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOut {
    pub name: String,
    pub address: String,
    pub octet_count: bool,
    pub max_reuse: Option<u32>,
}

/// Все буферы файла, по порядку. Повтор имени уже отмечен в `sections`.
pub fn build(sections: &[Section], diags: &mut Diags) -> Vec<RingOut> {
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Ring) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "секция ring без имени");
            continue;
        };
        let mut ring = RingOut { name, line: s.line, size: DEFAULT_SIZE, ..RingOut::default() };
        for d in &s.body {
            directive(&mut ring, d, diags);
        }
        out.push(ring);
    }
    out
}

/// The size of a ring when `size` is not written: HAProxy's `BUFSIZE`.
pub const DEFAULT_SIZE: u64 = 16384;

fn directive(r: &mut RingOut, d: &Directive, diags: &mut Diags) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;
    match kw {
        "description" => {
            if args.is_empty() {
                diags.error(line, "description: нужен текст");
            } else {
                r.description = Some(args.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" "));
            }
        }
        "format" => match args {
            [f] => match FORMATS.iter().find(|x| **x == f.text) {
                Some(found) => r.format = Some(found),
                None => diags.error(line, format!("format: неизвестный формат \"{}\", допустимы {}", f.text, FORMATS.join(", "))),
            },
            _ => diags.error(line, "format: нужен один формат"),
        },
        "maxlen" => match one_number(args) {
            Some(n) if n > 0 => {
                let clamped = n.clamp(MIN_MAXLEN, MAX_MAXLEN);
                if clamped != n {
                    diags.warn(line, format!("maxlen {n} вне пределов UniProxy: взято {clamped}"));
                }
                r.maxlen = Some(clamped);
            }
            _ => diags.error(line, "maxlen: нужно положительное число байт"),
        },
        "size" => match args {
            [s] => match size_bytes(&s.text) {
                Some(n) if n > 0 => {
                    let clamped = n.clamp(RingDef::MIN_SIZE, MAX_SIZE);
                    if clamped != n {
                        diags.warn(line, format!("size {n} вне пределов UniProxy: взято {clamped}"));
                    }
                    r.size = clamped;
                }
                _ => diags.error(line, format!("size: неверный размер \"{}\"", s.text)),
            },
            _ => diags.error(line, "size: нужен один размер"),
        },
        "timeout" => timeout(r, args, line, diags),
        "server" => server(r, args, line, diags),
        "backing-file" => diags.error(
            line,
            "backing-file не переносится: буфер UniProxy живёт в памяти процесса, а файл, отображённый в память, \
             требует unsafe вне uniproxy-io; для журнала после падения пишите в файл (log ... /путь) или в сервер",
        ),
        other => diags.error(line, format!("директива \"{other}\" не допускается в секции ring")),
    }
}

fn one_number(args: &[Word]) -> Option<u64> {
    match args {
        [n] if !n.text.is_empty() && n.text.bytes().all(|b| b.is_ascii_digit()) => n.text.parse().ok(),
        _ => None,
    }
}

/// `size` в HAProxy: число байт, либо с суффиксом k, m или g (степени двойки).
fn size_bytes(text: &str) -> Option<u64> {
    let (digits, mult) = match text.chars().last()? {
        'k' | 'K' => (&text[..text.len() - 1], 1u64 << 10),
        'm' | 'M' => (&text[..text.len() - 1], 1 << 20),
        'g' | 'G' => (&text[..text.len() - 1], 1 << 30),
        _ => (text, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(mult)
}

fn timeout(r: &mut RingOut, args: &[Word], line: usize, diags: &mut Diags) {
    let [which, value] = args else {
        diags.error(line, "timeout: нужны connect или server и время");
        return;
    };
    let ms = match time::parse_ms(&value.text) {
        Ok(ms) => ms,
        Err(e) => {
            diags.error(line, format!("timeout: {e}"));
            return;
        }
    };
    match which.text.as_str() {
        "connect" => r.connect_ms = Some(ms),
        "server" => r.server_ms = Some(ms),
        other => diags.error(line, format!("timeout \"{other}\" не допускается в секции ring: connect или server")),
    }
}

/// `server NAME ADDR [log-proto legacy|octet-count] [max-reuse N]`.
fn server(r: &mut RingOut, args: &[Word], line: usize, diags: &mut Diags) {
    let [name, addr, params @ ..] = args else {
        diags.error(line, "server: нужны имя и адрес");
        return;
    };
    if !addr.text.contains(':') {
        diags.error(line, format!("server {}: адрес \"{}\" без порта, нужен host:port", name.text, addr.text));
        return;
    }
    let (mut octet_count, mut max_reuse) = (false, None);
    let mut i = 0;
    while i < params.len() {
        match (params[i].text.as_str(), params.get(i + 1).map(|w| w.text.as_str())) {
            ("log-proto", Some("legacy")) => octet_count = false,
            ("log-proto", Some("octet-count")) => octet_count = true,
            ("log-proto", _) => {
                diags.error(line, "log-proto: допустимы legacy и octet-count");
                return;
            }
            ("max-reuse", value) => match value.map(str::parse::<i64>) {
                Some(Ok(-1)) => max_reuse = None,
                Some(Ok(n)) if u32::try_from(n).is_ok() => max_reuse = u32::try_from(n).ok(),
                _ => {
                    diags.error(line, "max-reuse: нужно -1 или целое число от 0");
                    return;
                }
            },
            (other, _) => {
                diags.error(line, format!("параметр server \"{other}\" в секции ring не переносится: UniProxy берёт только log-proto и max-reuse"));
                return;
            }
        }
        i += 2;
    }
    if r.servers.iter().any(|s| s.name == name.text) {
        diags.error(line, format!("server {}: такое имя уже есть в этой секции", name.text));
        return;
    }
    r.servers.push(ServerOut { name: name.text.clone(), address: addr.text.clone(), octet_count, max_reuse });
}

/// `log ring@NAME` в файле называет буфер, которого нет: ошибка на строке этой директивы.
pub fn check_log_refs(sections: &[Section], rings: &[RingOut], diags: &mut Diags) {
    for s in sections {
        for d in &s.body {
            if d.words[0].text != "log" {
                continue;
            }
            let Some(target) = d.words.get(1).and_then(|w| w.text.strip_prefix("ring@")) else {
                continue;
            };
            if !rings.iter().any(|r| r.name == target) {
                diags.error(d.line, format!("log ring@{target}: секция ring \"{target}\" не объявлена"));
            }
        }
    }
}

/// The YAML `rings:` block, or nothing when there are no rings.
pub fn render(rings: &[RingOut]) -> String {
    let mut out = String::new();
    if rings.is_empty() {
        return out;
    }
    let _ = writeln!(out, "rings:");
    for r in rings {
        let _ = writeln!(out, "  {}:", quote(&r.name));
        if let Some(d) = &r.description {
            let _ = writeln!(out, "    description: {}", quote(d));
        }
        if let Some(f) = r.format {
            let _ = writeln!(out, "    format: {f}");
        }
        if let Some(m) = r.maxlen {
            let _ = writeln!(out, "    maxlen: \"{m}b\"");
        }
        let _ = writeln!(out, "    size: \"{}b\"", r.size);
        if r.connect_ms.is_some() || r.server_ms.is_some() {
            let _ = writeln!(out, "    timeouts:");
            if let Some(ms) = r.connect_ms {
                let _ = writeln!(out, "      connect: {}", quote(&crate::time::format_ms(ms)));
            }
            if let Some(ms) = r.server_ms {
                let _ = writeln!(out, "      server: {}", quote(&crate::time::format_ms(ms)));
            }
        }
        if !r.servers.is_empty() {
            let _ = writeln!(out, "    servers:");
            for s in &r.servers {
                let _ = writeln!(out, "      {}:", quote(&s.name));
                let _ = writeln!(out, "        address: {}", quote(&s.address));
                if s.octet_count {
                    let _ = writeln!(out, "        log_proto: octet-count");
                }
                if let Some(n) = s.max_reuse {
                    let _ = writeln!(out, "        max_reuse: {n}");
                }
            }
        }
    }
    out
}
