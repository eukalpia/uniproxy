//! Блок `cookie`: липкие сессии для бэкендов.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{bool_value, fields, get, text, typed};

const COOKIE_KEYS: &[&str] = &[
    "name", "mode", "preserve", "indirect", "nocache", "httponly", "secure", "domain", "maxidle", "maxlife", "dynamic", "dynamic_cookie_key",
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
    let domain = decode_cookie_domain(d, entries, &mut ok);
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
        domain,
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

/// `domain`: только буквы, цифры, `.` и `-`; в нижнем регистре.
fn decode_cookie_domain(d: &mut Diags, entries: &[Entry], ok: &mut bool) -> Option<String> {
    match get(entries, "domain") {
        Some(e) => match text(d, &e.value) {
            Some(dom) if !dom.is_empty() && dom.len() <= 253 && dom.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => {
                Some(dom.to_ascii_lowercase())
            }
            Some(dom) => {
                d.err(e.value.pos, format!("неверный домен cookie \"{dom}\""), None);
                *ok = false;
                None
            }
            None => {
                *ok = false;
                None
            }
        },
        None => None,
    }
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

/// A cookie name or server value: 1 to 64 of ASCII letters, digits, `_`, `-` and `.`.
fn cookie_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
