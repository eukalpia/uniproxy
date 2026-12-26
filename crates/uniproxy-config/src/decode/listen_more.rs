//! `listen.more`: адреса HTTP и HTTPS сверх главных. У каждого свои сайты, их ключи — `"host@имя"`.

use std::collections::HashSet;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::ValueError;

use super::listen::{CertSources, ListenBlock};
use super::listen_opts::{Role, decode_listener};
use super::rules::{decode_acls, decode_rule_list};
use super::util::{block, bool_value, get, nearest, valid_ident};

/// Так в статистике и в `fe_name` называются главные адреса.
const TAKEN: &[&str] = &["http", "https"];

/// Блок `listen.more` с местом каждого имени.
pub(super) fn decode_more(d: &mut Diags, node: &Node) -> Vec<(MoreListen, Pos)> {
    let Some(entries) = block(d, node) else { return Vec::new() };
    let mut more: Vec<(MoreListen, Pos)> = Vec::new();
    for e in entries {
        if !valid_ident(&e.key) {
            d.err(e.key_pos, format!("listen.more: неверное имя \"{}\"", e.key), Some("до 64 букв, цифр, '_', '-' и '.'".into()));
            continue;
        }
        if TAKEN.contains(&e.key.as_str()) {
            d.err(e.key_pos, format!("listen.more: имя {} занято: так называется listen.{}", e.key, e.key), Some("дайте адресу другое имя".into()));
            continue;
        }
        // (Два одинаковых ключа — ошибка самого YAML.)
        if let Some(listener) = decode_one(d, e) {
            more.push((listener, e.key_pos));
        }
    }
    more
}

fn decode_one(d: &mut Diags, e: &Entry) -> Option<MoreListen> {
    let inner: &[Entry] = if let Kind::Map(entries) = &e.value.kind { entries } else { &[] };
    let listener = decode_listener(d, &e.value, Role::More);
    let tls = get(inner, "tls").map_or(Some(false), |e| bool_value(d, &e.value));
    let acls = get(inner, "acls").map_or(Some(Vec::new()), |e| decode_acls(d, &e.value));
    let tcp_request = get(inner, "tcp_request").map_or(Some(Vec::new()), |e| decode_rule_list(d, &e.value));
    let (address, opts) = listener?;
    if let Some(name) = opts.of_tls().filter(|_| tls == Some(false)) {
        d.err(e.key_pos, format!("listen.more.{}: {name} есть только у TLS", e.key), Some("включите его: tls: true у адреса".into()));
        return None;
    }
    Some(MoreListen { name: e.key.clone(), address, tls: tls?, opts, acls: acls?, tcp_request: tcp_request? })
}

/// Ключ блока `sites`: имя хоста и, после `@`, имя адреса.
pub(super) fn split_key(key: &str) -> (&str, Option<&str>) {
    key.split_once('@').map_or((key, None), |(host, listener)| (host, Some(listener)))
}

/// Имя адреса в ключе сайта. Есть ли такой, проверяет [`match_sites`].
pub(super) fn listener_name(name: &str) -> Result<String, ValueError> {
    if TAKEN.contains(&name) {
        return Err(ValueError { message: format!("@{name}: это главный адрес"), hint: Some("сайт на главных адресах пишется без @".into()) });
    }
    if !valid_ident(name) {
        return Err(ValueError { message: format!("неверное имя адреса \"@{name}\""), hint: Some("после @ стоит имя из listen.more, например \"example.com@internal\"".into()) });
    }
    Ok(name.to_owned())
}

/// Согласует сайты дополнительных адресов с их адресами: каждый сайт стоит на известном адресе, у
/// каждого адреса есть сайты, и TLS есть либо у обоих, либо ни у кого.
pub(super) fn match_sites(d: &mut Diags, listen: &ListenBlock, sites_entry: Option<&Entry>, sites: &mut [Site], certs: &CertSources<'_>) {
    let known = |name: &str| listen.more.iter().map(|(l, _)| l).find(|l| l.name == name);
    for site in sites.iter_mut() {
        if let Some(listener) = site.listener.as_deref().and_then(known) {
            // Сюда не приходят по открытому HTTP за сайтом с TLS: перенаправлять некого.
            site.http = HttpMode::Serve;
            if !listener.tls {
                site.tls = TlsMode::Off;
            }
        }
    }
    // Открыт ли порт, на котором отвечают на проверки ACME: сам он открывается только для своих сайтов.
    let answers_acme = listen.http.listener().is_some_and(|l| l.pos.is_some() || sites.iter().any(|s| s.listener.is_none()));
    let need_http: HashSet<String> = sites.iter().filter(|s| !answers_acme && certs.need_http(&s.tls)).map(|s| s.key().into_owned()).collect();
    let mut used: Vec<&str> = Vec::new();
    if let Some(Entry { value: Node { kind: Kind::Map(entries), .. }, .. }) = sites_entry {
        for site in entries {
            let (host, Some(name)) = split_key(&site.key) else { continue };
            used.push(name);
            match known(name) {
                Some(listener) => check_site(d, listener, site, !need_http.contains(&format!("{}@{name}", host.to_ascii_lowercase()))),
                None if listener_name(name).is_err() || listen.more_is_bad => {} // сказано раньше
                None => unknown(d, listen, site.key_pos, name),
            }
        }
    }
    for (l, pos) in listen.more.iter().filter(|(l, _)| !used.contains(&l.name.as_str())) {
        d.err(*pos, format!("listen.more.{}: здесь нет ни одного сайта", l.name), Some(format!("сайт этого адреса пишется так: \"example.com@{0}\" или \"*@{0}\"", l.name)));
    }
}

fn unknown(d: &mut Diags, listen: &ListenBlock, pos: Pos, name: &str) {
    let names: Vec<&str> = listen.more.iter().map(|(l, _)| l.name.as_str()).collect();
    let hint = match nearest(name, &names) {
        Some(near) => format!("может быть, \"@{near}\"?"),
        None if names.is_empty() => format!("объявите его: listen: {{ more: {{ {name}: {{ address: \":8080\" }} }} }}"),
        None => format!("есть: {}", names.join(", ")),
    };
    d.err(pos, format!("нет адреса listen.more.{name}"), Some(hint));
}

/// Чего сайт просит, а его адрес не даёт. `gets_cert`: сертификат для имени может появиться.
fn check_site(d: &mut Diags, listener: &MoreListen, site: &Entry, gets_cert: bool) {
    let Kind::Map(keys) = &site.value.kind else { return };
    let name = &listener.name;
    let (tls, client_auth) = (get(keys, "tls"), get(keys, "client_auth"));
    let off = tls.is_some_and(|e| matches!(&e.value.kind, Kind::Scalar { text, .. } if text == "off"));
    if let Some(e) = get(keys, "http").filter(|e| matches!(&e.value.kind, Kind::Scalar { text, .. } if text == "redirect")) {
        d.err(e.key_pos, "http: redirect — для сайтов на главных адресах: у дополнительного адреса один протокол", None);
    }
    match (listener.tls, tls.filter(|_| !off).or(client_auth)) {
        (false, Some(e)) => d.err(e.key_pos, format!("сайту нужен TLS, а адрес listen.more.{name} без него"), Some("включите его: tls: true у адреса".into())),
        (false, None) => {}
        (true, _) if off => {
            let pos = tls.map_or(site.key_pos, |e| e.value.pos);
            d.err(pos, format!("tls: off, а адрес listen.more.{name} принимает только TLS"), None);
        }
        (true, _) if !gets_cert => d.err(
            tls.map_or(site.key_pos, |e| e.value.pos),
            "автоматический сертификат выдаётся через listen.http, а он не открыт",
            Some("задайте сайту tls: {cert, key} или откройте порт: listen: { http: \":80\" }".into()),
        ),
        (true, _) => {}
    }
}

/// Повтор сайта: одно имя хоста на одном адресе.
pub(super) fn repeated(d: &mut Diags, pos: Pos, key: &str, first: Pos) {
    d.err(pos, format!("сайт \"{key}\" уже объявлен"), Some(first_at(first)));
}
