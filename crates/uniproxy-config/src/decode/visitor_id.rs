//! `visitor_id` of a site: a cookie that tells one visitor from another. It is made of rules, which are put
//! around those of the site, and of nothing else.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind};
use crate::value;

use super::cookie::cookie_token;
use super::util::{bool_value, fields, get, text, typed};

/// The rules for a visitor.
#[derive(Default)]
pub(super) struct VisitorRules {
    /// Before all others on a request.
    pub request: Vec<RuleText>,
    /// After all others on an answer.
    pub after: Vec<RuleText>,
}

/// Nobody else makes such a value, so it can go into a log and a header.
const VALUE: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$";

/// `on`, `off` or a block. `https`: the site is served with TLS.
pub(super) fn decode_visitor_id(d: &mut Diags, entry: Option<&Entry>, https: bool) -> Option<VisitorRules> {
    let Some(Entry { value: node, .. }) = entry else { return Some(VisitorRules::default()) };
    let entries = match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(VisitorRules::default()),
        Kind::Scalar { text, .. } if text == "on" => &[],
        Kind::Scalar { .. } => {
            d.err(node.pos, "visitor_id: ожидалось on, off или блок", None);
            return None;
        }
        _ => fields(d, node, &["name", "max_age", "domain", "path", "same_site", "http_only", "secure"])?,
    };
    let name = match get(entries, "name") {
        None => Some("visitor".to_owned()),
        Some(e) => match text(d, &e.value)? {
            name if cookie_token(name) => Some(name.to_owned()),
            name => {
                d.err(e.value.pos, format!("неверное имя cookie \"{name}\""), Some("допустимы буквы, цифры, _, - и . до 64 символов".into()));
                None
            }
        },
    };
    let max_age = match get(entries, "max_age") {
        None => Some(Some(365 * 24 * 3600)),
        // (Until the browser is closed.)
        Some(e) if text(d, &e.value) == Some("session") => Some(None),
        Some(e) => typed(d, &e.value, value::parse_long_duration).map(|age| Some(age.as_secs().max(1))),
    };
    let domain = match get(entries, "domain") {
        None => Some(None),
        Some(e) => match text(d, &e.value)?.to_ascii_lowercase() {
            domain if value::is_host_name(&domain) => Some(Some(domain)),
            domain => {
                d.err(e.value.pos, format!("неверный домен cookie \"{domain}\""), None);
                None
            }
        },
    };
    let path = match get(entries, "path") {
        None => Some("/".to_owned()),
        Some(e) => match text(d, &e.value)? {
            path if path.starts_with('/') && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b)) => Some(path.to_owned()),
            path => {
                d.err(e.value.pos, format!("неверный путь cookie \"{path}\""), None);
                None
            }
        },
    };
    let http_only = match get(entries, "http_only") {
        None => Some(true),
        Some(e) => bool_value(d, &e.value),
    };
    let secure = match get(entries, "secure") {
        None => Some(https),
        Some(e) => bool_value(d, &e.value),
    };
    let same_site = match get(entries, "same_site") {
        None => Some(Some("Lax")),
        Some(e) => match text(d, &e.value)? {
            "lax" => Some(Some("Lax")),
            "strict" => Some(Some("Strict")),
            "none" if secure == Some(false) => {
                d.err(e.value.pos, "same_site: none без secure браузеры не примут", Some("добавьте secure: true, если перед прокси есть HTTPS".into()));
                None
            }
            "none" => Some(Some("None")),
            "off" => Some(None),
            other => {
                d.err(e.value.pos, format!("same_site: \"{other}\""), Some("lax, strict, none или off".into()));
                None
            }
        },
    };
    let (name, max_age, domain, path) = (name?, max_age?, domain?, path?);
    let mut cookie = format!("{name}=%[var(txn.visitor_new)]; Path={path}");
    max_age.iter().for_each(|age| cookie.push_str(&format!("; Max-Age={age}")));
    domain.iter().for_each(|domain| cookie.push_str(&format!("; Domain={domain}")));
    same_site?.iter().for_each(|same_site| cookie.push_str(&format!("; SameSite={same_site}")));
    cookie.push_str(if http_only? { "; HttpOnly" } else { "" });
    cookie.push_str(if secure? { "; Secure" } else { "" });
    let rule = |text: String| RuleText { text, file: d.file().to_string(), line: node.pos.line, col: node.pos.col };
    Some(VisitorRules {
        request: vec![
            // (A client may send more than one of that name: what is looked at is what was taken.)
            rule(format!("set-var(txn.visitor_id) req.cook({name})")),
            rule(format!("unset-var(txn.visitor_id) unless {{ var(txn.visitor_id) -m reg {VALUE} }}")),
            rule("set-var(txn.visitor_new) uuid unless { var(txn.visitor_id) -m found }".into()),
            rule("set-var(txn.visitor_id) var(txn.visitor_new) if { var(txn.visitor_new) -m found }".into()),
        ],
        // A cache on the way would give the cookie of one visitor to all.
        after: vec![rule(format!("add-header Set-Cookie \"{cookie}\" if {{ var(txn.visitor_new) -m found }} !{{ res.hdr(cache-control) -m reg -i (public|s-maxage) }}"))],
    })
}
