//! Server parameters of name resolution: `resolvers`, `resolve-prefer`, `resolve-net`,
//! `resolve-opts` and `init-addr`. The DNS block is built from the first three in `routes/dns.rs`;
//! the last two are checked here, because UniProxy has no setting for them.

use super::Ctx;
use crate::lexer::Word;
use std::net::IpAddr;
use uniproxy_config::model::{IpFamily, IpNet};
use uniproxy_config::value::parse_ip_net;

#[derive(Debug, Clone, Default)]
pub struct ServerDns {
    /// `resolvers NAME`, со строкой.
    pub resolvers: Option<(String, usize)>,
    /// `resolve-prefer`, со строкой. Без него HAProxy предпочитает ipv6 — см. `routes/dns.rs`.
    pub prefer: Option<(IpFamily, usize)>,
    /// `resolve-net`, со строкой.
    pub net: Option<(Vec<IpNet>, usize)>,
}

/// Возвращает `true`, если параметр разобран здесь.
pub(super) fn param(
    d: &mut ServerDns,
    opt: &str,
    args: &[Word],
    i: &mut usize,
    line: usize,
    cx: &mut Ctx<'_>,
) -> bool {
    match opt {
        "resolvers" => match take(args, i) {
            Some(name) => d.resolvers = Some((name, line)),
            None => cx.diags.error(line, "server: resolvers без имени секции"),
        },
        "resolve-prefer" => match take(args, i).as_deref() {
            Some("ipv4") => d.prefer = Some((IpFamily::V4, line)),
            Some("ipv6") => d.prefer = Some((IpFamily::V6, line)),
            other => cx.diags.error(
                line,
                format!("server: resolve-prefer {}: ожидалось ipv4 или ipv6", other.unwrap_or("")),
            ),
        },
        "resolve-net" => match take(args, i) {
            Some(list) => match list.split(',').map(parse_ip_net).collect::<Result<Vec<_>, _>>() {
                Ok(nets) => d.net = Some((nets, line)),
                Err(e) => cx.diags.error(line, format!("server: resolve-net \"{list}\": {}", e.message)),
            },
            None => cx.diags.error(line, "server: resolve-net без сетей"),
        },
        "resolve-opts" => match take(args, i) {
            Some(list) => resolve_opts(&list, line, cx),
            None => cx.diags.error(line, "server: resolve-opts без параметров"),
        },
        "init-addr" => match take(args, i) {
            Some(list) => init_addr(&list, line, cx),
            None => cx.diags.error(line, "server: init-addr без способов"),
        },
        _ => return false,
    }
    true
}

fn take(args: &[Word], i: &mut usize) -> Option<String> {
    let v = args.get(*i).map(|w| w.text.clone());
    *i += 1;
    v
}

/// `allow-dup-ip` молча: два сервера одного имени могут получить один адрес, как и у UniProxy.
/// `prevent-dup-ip` и `ignore-weight` — предупреждение: UniProxy не различает эти режимы и не
/// отбрасывает вес из SRV.
fn resolve_opts(list: &str, line: usize, cx: &mut Ctx<'_>) {
    for opt in list.split(',') {
        match opt {
            "allow-dup-ip" => {}
            "prevent-dup-ip" => cx.diags.warn(line, "resolve-opts prevent-dup-ip: UniProxy не отличает этот режим от allow-dup-ip, проверьте, что серверам одного имени можно делить адрес"),
            "ignore-weight" => cx.diags.warn(line, "resolve-opts ignore-weight не переносится: вес берётся из SRV-записи"),
            other => cx.diags.error(line, format!("server: resolve-opts \"{other}\" неизвестен")),
        }
    }
}

/// `init-addr last,libc,none`. UniProxy не отказывается запускаться из-за имени: серверу без адреса
/// он ждёт имя, так что `none` здесь уже поведение по умолчанию. Адрес из конфига и состояние из
/// state-файла не переносятся.
fn init_addr(list: &str, line: usize, cx: &mut Ctx<'_>) {
    let mut has_none = false;
    let mut has_ip = false;
    for method in list.split(',') {
        match method {
            "none" => has_none = true,
            "libc" => {}
            "last" => cx.diags.warn(line, "init-addr last не переносится: state-файла серверов нет, UniProxy ждёт имя"),
            other => match other.parse::<IpAddr>() {
                Ok(_) => has_ip = true,
                Err(_) => cx.diags.error(line, format!("server: init-addr \"{other}\" неизвестен: last, libc, none или IP-адрес")),
            },
        }
    }
    if has_ip {
        cx.diags.warn(line, "init-addr с IP-адресом игнорируется: адрес берётся из DNS, а не из конфига");
    } else if !has_none {
        // Без none HAProxy не запустится, если имени нет; UniProxy запускает сервер и ждёт имя.
        cx.diags.warn(line, "init-addr без none: HAProxy не запустился бы без адреса, UniProxy запускает сервер и ждёт имя");
    }
}
