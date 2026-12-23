//! Секция `resolvers`: DNS-серверы и сроки поиска имён для серверов, заданных именем.
//! Сопоставление с блоком `dns` делает `routes/dns.rs`; здесь только разбор директив.

use crate::diag::Diags;
use crate::lexer::Word;
use crate::sections::{Directive, Kind, Section};
use crate::time;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// Наибольший ответ, который можно объявить: `packet_size` в `dns` до 8192.
const MAX_PAYLOAD: u32 = 8192;

/// Значение с номером строки, как оно записано в секции.
pub type Timed = (u64, usize);

/// Секция `resolvers NAME`, разобранная до сопоставления с серверами.
#[derive(Debug, Clone, Default)]
pub struct ResolversDef {
    pub line: usize,
    /// `nameserver NAME ADDR`, по порядку.
    pub nameservers: Vec<NameServer>,
    /// `parse-resolv-conf`, со строкой.
    pub resolv_conf: Option<usize>,
    /// `accepted_payload_size`, байты (уже ограничены 512..8192).
    pub payload: Option<(u16, usize)>,
    /// `resolve_retries`, попытки (уже ограничены 1..10).
    pub retries: Option<(u32, usize)>,
    /// `timeout resolve`, миллисекунды: срок, через который имя сервера ищется снова.
    pub resolve: Option<Timed>,
    /// `timeout retry`, миллисекунды.
    pub retry: Option<Timed>,
    pub hold: Hold,
}

#[derive(Debug, Clone)]
pub struct NameServer {
    pub name: String,
    pub addr: SocketAddr,
}

/// `hold <статус> <срок>`, миллисекунды. `hold valid` здесь нет: это срок ответа, который никому
/// больше не нужен (`do-resolve`), на имена серверов он не влияет (`resolv_resolution_timeout`).
#[derive(Debug, Clone, Default)]
pub struct Hold {
    pub nx: Option<Timed>,
    pub refused: Option<Timed>,
    pub timeout: Option<Timed>,
    pub other: Option<Timed>,
    pub obsolete: Option<Timed>,
}

/// Все секции `resolvers` по имени. Повтор имени уже отмечен в `sections`.
pub fn build(sections: &[Section], diags: &mut Diags) -> HashMap<String, ResolversDef> {
    let mut out = HashMap::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Resolvers) {
        let Some(name) = s.name.clone() else { continue };
        let mut def = ResolversDef { line: s.line, ..ResolversDef::default() };
        for d in &s.body {
            directive(&mut def, d, diags);
        }
        out.insert(name, def);
    }
    out
}

fn directive(def: &mut ResolversDef, d: &Directive, diags: &mut Diags) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;
    match kw {
        "nameserver" => nameserver(def, args, line, diags),
        "parse-resolv-conf" => {
            if args.is_empty() {
                def.resolv_conf = Some(line);
            } else {
                diags.error(line, "parse-resolv-conf не принимает аргументов");
            }
        }
        "accepted_payload_size" => match args {
            [n] => match n.text.parse::<u32>() {
                Ok(v) if v < 512 => {
                    diags.error(line, format!("accepted_payload_size {v}: меньше 512 байт (минимум по RFC 6891)"))
                }
                Ok(v) => {
                    if v > MAX_PAYLOAD {
                        diags.warn(line, format!("accepted_payload_size {v} больше 8192: UniProxy принимает до 8192 байт, берётся 8192"));
                    }
                    def.payload = Some((v.min(MAX_PAYLOAD) as u16, line));
                }
                Err(_) => diags.error(line, format!("accepted_payload_size: ожидалось число, получено \"{}\"", n.text)),
            },
            _ => diags.error(line, "accepted_payload_size: нужно одно число в байтах"),
        },
        "resolve_retries" => match args {
            [n] => match n.text.parse::<u32>() {
                Ok(0) => diags.error(line, "resolve_retries 0: ни одного запроса не будет"),
                Ok(v) => {
                    if v > 10 {
                        diags.warn(line, format!("resolve_retries {v} больше 10: UniProxy делает до 10 попыток"));
                    }
                    def.retries = Some((v.min(10), line));
                }
                Err(_) => diags.error(line, format!("resolve_retries: ожидалось число, получено \"{}\"", n.text)),
            },
            _ => diags.error(line, "resolve_retries: нужно одно число"),
        },
        "timeout" => timeout(def, args, line, diags),
        "hold" => hold(&mut def.hold, args, line, diags),
        _ => diags.error(line, format!("директива \"{kw}\" в секции resolvers не поддерживается")),
    }
}

fn nameserver(def: &mut ResolversDef, args: &[Word], line: usize, diags: &mut Diags) {
    let [name, addr, params @ ..] = args else {
        diags.error(line, "nameserver: нужны имя и адрес DNS-сервера");
        return;
    };
    if def.nameservers.iter().any(|n| n.name == name.text) {
        diags.error(line, format!("nameserver \"{}\": имя уже используется в этой секции", name.text));
        return;
    }
    let text = addr.text.as_str();
    if text.starts_with("tcp@") {
        diags.error(line, format!("nameserver {}: tcp@ не поддерживается: DNS-сервер опрашивается по UDP, а большие ответы берутся по TCP сами", name.text));
        return;
    }
    let (text, family) = match text.split_once('@') {
        Some(("udp", rest)) => (rest, None),
        Some(("udp4", rest)) => (rest, Some(false)),
        Some(("udp6", rest)) => (rest, Some(true)),
        _ => (text.strip_prefix("dgram+").unwrap_or(text), None),
    };
    let sa = match server_addr(text) {
        Ok(sa) => sa,
        Err(msg) => {
            diags.error(line, format!("nameserver {}: {msg}", name.text));
            return;
        }
    };
    if let Some(v6) = family
        && v6 != sa.is_ipv6()
    {
        diags.error(line, format!("nameserver {}: адрес {text} не того семейства, что udp4@ или udp6@", name.text));
        return;
    }
    if !params.is_empty() {
        diags.warn(line, format!("параметры nameserver {} не переносятся: для UDP HAProxy их игнорирует", name.text));
    }
    def.nameservers.push(NameServer { name: name.text.clone(), addr: sa });
}

/// `10.0.0.2`, `10.0.0.2:5353`, `[::1]:5353`, `::1`. Порт 53, если не указан. Имена не переносятся:
/// DNS-серверу нужен адрес, иначе для его поиска понадобился бы другой DNS.
fn server_addr(text: &str) -> Result<SocketAddr, String> {
    if let Ok(sa) = text.parse::<SocketAddr>() {
        return check_port(sa, text);
    }
    let host = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')).unwrap_or(text);
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, 53)),
        Err(_) => Err(format!("адрес \"{text}\" не IP-адрес: имена DNS-серверов не переносятся, нужен IP")),
    }
}

fn check_port(sa: SocketAddr, text: &str) -> Result<SocketAddr, String> {
    if sa.port() == 0 {
        return Err(format!("порт 0 в адресе \"{text}\""));
    }
    Ok(sa)
}

fn timeout(def: &mut ResolversDef, args: &[Word], line: usize, diags: &mut Diags) {
    let [event, value] = args else {
        diags.error(line, "timeout: нужны событие и время");
        return;
    };
    let slot = match event.text.as_str() {
        "resolve" => &mut def.resolve,
        "retry" => &mut def.retry,
        other => {
            diags.error(line, format!("timeout \"{other}\": ожидалось resolve или retry"));
            return;
        }
    };
    match time::parse_ms(&value.text) {
        Ok(ms) => *slot = Some((ms, line)),
        Err(e) => diags.error(line, format!("timeout {}: {e}", event.text)),
    }
}

fn hold(h: &mut Hold, args: &[Word], line: usize, diags: &mut Diags) {
    let [status, value] = args else {
        diags.error(line, "hold: нужны статус и срок");
        return;
    };
    let mut unused = None;
    let slot = match status.text.as_str() {
        "nx" => &mut h.nx,
        "refused" => &mut h.refused,
        "timeout" => &mut h.timeout,
        "other" => &mut h.other,
        "obsolete" => &mut h.obsolete,
        "valid" => &mut unused,
        other => {
            diags.error(line, format!("hold \"{other}\": ожидалось nx, refused, timeout, other, obsolete или valid"));
            return;
        }
    };
    match period(&value.text) {
        Ok(ms) => *slot = Some((ms, line)),
        Err(e) => diags.error(line, format!("hold {}: {e}", status.text)),
    }
}

/// Срок `hold`: ноль допустим (`hold obsolete 0` — значение HAProxy по умолчанию). Прочие
/// единицы и запись те же, что у `time::parse_ms`.
fn period(text: &str) -> Result<u64, String> {
    let digits = text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let zero = digits > 0 && text[..digits].bytes().all(|b| b == b'0');
    if zero && matches!(&text[digits..], "" | "ms" | "s" | "m" | "h") {
        return Ok(0);
    }
    time::parse_ms(text)
}
