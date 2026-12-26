//! Блок `cookie`: липкие сессии для бэкендов.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{bool_value, fields, get, has_ctl, string_list, text, typed};

const COOKIE_KEYS: &[&str] = &[
    "name", "mode", "preserve", "indirect", "nocache", "httponly", "secure", "domain", "postonly", "attrs", "maxidle", "maxlife", "dynamic", "dynamic_cookie_key",
];

/// `cookie: { name, mode, indirect, nocache, httponly, secure, domain, maxidle, maxlife,
/// dynamic, dynamic_cookie_key }`. Only `mode: insert` (the default) is implemented.
pub(super) fn decode_cookie(d: &mut Diags, node: &Node) -> Option<CookiePersist> {
    let entries = fields(d, node, COOKIE_KEYS)?;
    let mut ok = true;
    let name = decode_cookie_name(d, node, entries);
    let mode = decode_cookie_mode(d, entries, &mut ok);
    let mut flag = |key: &str| match get(entries, key) {
        Some(e) => bool_value(d, &e.value).unwrap_or_else(|| {
            ok = false;
            false
        }),
        None => false,
    };
    let preserve = flag("preserve");
    let indirect = flag("indirect");
    let nocache = flag("nocache");
    let httponly = flag("httponly");
    let secure = flag("secure");
    let dynamic = flag("dynamic");
    let postonly = flag("postonly");
    let domains = decode_cookie_domains(d, entries, &mut ok);
    let attrs = decode_cookie_attrs(d, entries, &mut ok);
    let maxidle = decode_cookie_duration(d, entries, "maxidle", &mut ok);
    let maxlife = decode_cookie_duration(d, entries, "maxlife", &mut ok);
    let dynamic_cookie_key = decode_dynamic_cookie_key(d, node, entries, dynamic, &mut ok);
    if !ok {
        return None;
    }
    if preserve && mode != CookieMode::Insert {
        d.err(node.pos, "preserve имеет смысл только с mode: insert", None);
        return None;
    }
    Some(CookiePersist {
        name: name?,
        mode,
        preserve,
        indirect,
        nocache,
        httponly,
        secure,
        domains,
        attrs,
        postonly,
        maxidle,
        maxlife,
        dynamic_cookie_key,
    })
}

/// `name` обязателен и должен быть допустимым токеном.
fn decode_cookie_name(d: &mut Diags, node: &Node, entries: &[Entry]) -> Option<String> {
    match get(entries, "name") {
        Some(e) => match text(d, &e.value) {
            Some(n) if cookie_token(n) => Some(n.to_string()),
            Some(n) => {
                d.err(e.value.pos, format!("неверное имя cookie \"{n}\""), Some("допустимы буквы, цифры, _, - и . до 64 символов".into()));
                None
            }
            None => None,
        },
        None => {
            d.err(node.pos, "у cookie нет ключа name", None);
            None
        }
    }
}

fn decode_cookie_mode(d: &mut Diags, entries: &[Entry], ok: &mut bool) -> CookieMode {
    let mut mode = CookieMode::Insert;
    if let Some(e) = get(entries, "mode") {
        match text(d, &e.value) {
            Some("insert") => mode = CookieMode::Insert,
            Some("rewrite") => mode = CookieMode::Rewrite,
            Some("prefix") => mode = CookieMode::Prefix,
            _ => {
                d.err(e.value.pos, "неизвестный режим cookie, допустимо: insert, rewrite, prefix", None);
                *ok = false;
            }
        }
    }
    mode
}

/// `domain`: одна строка или список; только буквы, цифры, `.` и `-`; в нижнем регистре.
fn decode_cookie_domains(d: &mut Diags, entries: &[Entry], ok: &mut bool) -> Vec<String> {
    let Some(e) = get(entries, "domain") else { return Vec::new() };
    let items: Vec<&Node> = match &e.value.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![&e.value],
    };
    let mut out = Vec::new();
    for item in items {
        match text(d, item) {
            Some(dom) if !dom.is_empty() && dom.len() <= 253 && dom.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => {
                out.push(dom.to_ascii_lowercase());
            }
            Some(dom) => {
                d.err(item.pos, format!("неверный домен cookie \"{dom}\""), None);
                *ok = false;
            }
            None => *ok = false,
        }
    }
    out
}

/// `attrs`: строки, которые попадут в `Set-Cookie` как есть; без управляющих символов и `;`.
fn decode_cookie_attrs(d: &mut Diags, entries: &[Entry], ok: &mut bool) -> Vec<String> {
    let Some(e) = get(entries, "attrs") else { return Vec::new() };
    let Some(list) = string_list(d, &e.value, "attrs") else {
        *ok = false;
        return Vec::new();
    };
    let mut out = Vec::new();
    for (attr, pos) in list {
        if attr.is_empty() || attr.contains(';') || has_ctl(&attr) {
            d.err(pos, format!("атрибут cookie \"{attr}\" недопустим: без управляющих символов и ;"), None);
            *ok = false;
        } else {
            out.push(attr);
        }
    }
    out
}

/// `maxidle` и `maxlife`: длительность или ничего.
fn decode_cookie_duration(d: &mut Diags, entries: &[Entry], key: &str, ok: &mut bool) -> Option<Duration> {
    match get(entries, key) {
        Some(e) => match typed(d, &e.value, value::parse_duration) {
            Some(v) => Some(v),
            None => {
                *ok = false;
                None
            }
        },
        None => None,
    }
}

/// `dynamic_cookie_key` нужен ровно при `dynamic: true`.
fn decode_dynamic_cookie_key(d: &mut Diags, node: &Node, entries: &[Entry], dynamic: bool, ok: &mut bool) -> Option<String> {
    match (dynamic, get(entries, "dynamic_cookie_key")) {
        (true, Some(e)) => match text(d, &e.value) {
            Some("") => {
                d.err(e.value.pos, "dynamic_cookie_key пуст: имена серверов в cookie можно было бы вычислить", None);
                *ok = false;
                None
            }
            Some(k) => Some(k.to_string()),
            None => {
                *ok = false;
                None
            }
        },
        (true, None) => {
            d.err(node.pos, "dynamic: true требует dynamic_cookie_key", None);
            *ok = false;
            None
        }
        (false, Some(e)) => {
            d.err(e.key_pos, "dynamic_cookie_key имеет смысл только с dynamic: true", None);
            *ok = false;
            None
        }
        (false, None) => None,
    }
}

/// Значение cookie сервера: непустое, безопасное в заголовке `Set-Cookie` и в `Cookie`.
pub(super) fn server_cookie(d: &mut Diags, node: &Node) -> Option<String> {
    let v = text(d, node)?;
    if cookie_token(v) {
        Some(v.to_string())
    } else {
        d.err(node.pos, format!("неверное значение cookie сервера \"{v}\""), Some("допустимы буквы, цифры, _, - и . до 64 символов".into()));
        None
    }
}

/// `cookie:` of a server: `off` written without quotes is no cookie, any other text is a value.
pub(super) fn server_cookie_of(d: &mut Diags, node: &Node) -> Option<ServerCookie> {
    if let Kind::Scalar { text, quoted: false } = &node.kind
        && text == "off"
    {
        return Some(ServerCookie::Off);
    }
    server_cookie(d, node).map(ServerCookie::Named)
}

/// A cookie name or server value: 1 to 64 of ASCII letters, digits, `_`, `-` and `.`.
pub(super) fn cookie_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
