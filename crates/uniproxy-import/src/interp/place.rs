//! Addresses of `bind` and `server` lines (configuration.txt 11.1): IPv6 with or without brackets,
//! a family in front (`ipv4@`, `unix@`, `abns@`…), a path for a unix socket; and `unix-bind`, what
//! the unix sockets of `bind` lines have in common.

use super::Ctx;
use super::logging::GlobalOpts;
use crate::lexer::Word;
use uniproxy_config::model::{Address, ListenOptions};
use uniproxy_config::value::{self, parse_address};

/// `unix-bind` of the global section.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnixBind {
    /// Goes before every path.
    prefix: String,
    mode: Option<u32>,
    user: Option<String>,
    group: Option<String>,
}

impl UnixBind {
    /// Gives a unix socket what its `bind` line does not say.
    pub(super) fn complete(&self, own: &mut ListenOptions) {
        own.mode = own.mode.or(self.mode);
        own.user = own.user.take().or_else(|| self.user.clone());
        own.group = own.group.take().or_else(|| self.group.clone());
    }
}

/// `unix-bind [prefix P] [mode M] [user U] [uid N] [group G] [gid N]`. `false`: another keyword.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    if kw != "unix-bind" {
        return false;
    }
    let u = &mut g.unix_bind;
    for pair in args.chunks(2) {
        let [name, v] = pair else {
            cx.diags.error(line, format!("unix-bind: {} без значения", pair[0].text));
            continue;
        };
        let v = &v.text;
        let read = match name.text.as_str() {
            "prefix" => {
                u.prefix.clone_from(v);
                continue;
            }
            "mode" => value::parse_mode(v).map(|m| u.mode = Some(m)),
            "user" | "uid" => value::parse_account(v).map(|n| u.user = Some(n)),
            "group" | "gid" => value::parse_account(v).map(|n| u.group = Some(n)),
            other => {
                cx.diags.error(line, format!("unix-bind: неизвестный параметр \"{other}\""));
                continue;
            }
        };
        if let Err(e) = read {
            cx.diags.error(line, format!("unix-bind: {}", e.message));
        }
    }
    true
}

/// The address of a `bind` line.
pub(crate) fn of_bind(text: &str, unix: &UnixBind) -> Result<Address, String> {
    match split(text)? {
        Place::Unix("unix", path) => read(&format!("unix:{}{path}", unix.prefix)),
        Place::Unix(kind, name) => read(&format!("{kind}:{name}")),
        Place::Inet(family, at) => {
            let at = at.strip_prefix('*').filter(|port| port.starts_with(':')).unwrap_or(at);
            match (family, at.starts_with(':') && !at.starts_with("::")) {
                (Some(4), true) => read(&format!("0.0.0.0{at}")),
                (Some(6), true) => read(&format!("[::]{at}")),
                _ => of_family(family, read(&bracketed(at))?),
            }
        }
    }
}

/// The address of a `server` line, `port` being that of its template or of the default server.
pub(super) fn of_server(text: &str, port: Option<u16>) -> Result<Address, String> {
    let (family, at) = match split(text)? {
        Place::Unix(kind, name) => return read(&format!("{kind}:{name}")),
        Place::Inet(family, at) => (family, bracketed(at)),
    };
    let has_port = if at.starts_with('[') { at.contains("]:") } else { at.contains(':') };
    let address = match (has_port, port) {
        (true, _) => read(&at)?,
        (false, Some(p)) => read(&format!("{at}:{p}"))?,
        (false, None) => return Err("нет порта: укажите host:port".into()),
    };
    match address {
        Address::Any { .. } => Err("нужен хост, а не один порт".into()),
        address => of_family(family, address),
    }
}

enum Place<'a> {
    /// The IP version, if it is said, and the rest.
    Inet(Option<u8>, &'a str),
    /// `unix`, `abns` or `abnsz`, and the name.
    Unix(&'a str, &'a str),
}

fn split(text: &str) -> Result<Place<'_>, String> {
    if text.starts_with('/') {
        return Ok(Place::Unix("unix", text));
    }
    let Some((family, rest)) = text.split_once('@') else { return Ok(Place::Inet(None, text)) };
    Ok(match family {
        "ip" | "tcp" => Place::Inet(None, rest),
        "ipv4" | "tcp4" => Place::Inet(Some(4), rest),
        "ipv6" | "tcp6" => Place::Inet(Some(6), rest),
        "unix" | "uxst" => Place::Unix("unix", rest),
        "abns" | "abnsz" => Place::Unix(family, rest),
        _ => return Err(format!("семейство {family}@ не переносится")),
    })
}

fn read(text: &str) -> Result<Address, String> {
    parse_address(text).map_err(|e| e.message)
}

/// HAProxy takes what comes after the last colon for the port: `:::80`, `2001:db8::1:80`.
fn bracketed(at: &str) -> String {
    match at.rsplit_once(':') {
        Some((ip, port)) if !at.starts_with('[') && ip.contains(':') => format!("[{ip}]:{port}"),
        _ => at.to_string(),
    }
}

/// `address`, unless it is not of the version that `family` says.
fn of_family(family: Option<u8>, address: Address) -> Result<Address, String> {
    match (family, &address) {
        (None, _) => Ok(address),
        (Some(4), Address::Ip(a)) if a.is_ipv4() => Ok(address),
        (Some(6), Address::Ip(a)) if a.is_ipv6() => Ok(address),
        (Some(v), Address::Name { .. }) => Err(format!("имя только с адресами IPv{v} не переносится: предпочтение задаёт dns.prefer")),
        (Some(v), _) => Err(format!("это не адрес IPv{v}")),
    }
}
