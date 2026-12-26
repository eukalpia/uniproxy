//! The block `stats` of a route.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::stats_guard;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::listen::ListenBlock;
use super::rules::decode_rule_list;
use super::util::{bool_value, fields, get, has_ctl, required, string_list, text, typed};

const KEYS: &[&str] = &["uri", "title", "description", "node", "version", "refresh", "scope", "legends", "admin", "public"];

/// What a route with `stats` can have besides. The page needs no servers and has no response of one.
const ROUTE_KEYS: &[&str] = &["stats", "name", "path", "methods", "header", "query", "if", "unless", "http_request", "http_after_response", "forward_auth", "tracing"];

/// The longest text of the heading.
const MAX_TEXT: usize = 256;

/// Tells of the keys beside `stats` that would do nothing.
pub(super) fn check_keys(d: &mut Diags, entries: &[Entry]) {
    for e in entries.iter().filter(|e| !ROUTE_KEYS.contains(&e.key.as_str())) {
        let hint = (e.key == "by_name").then(|| "страницу находят только по её uri".to_owned());
        d.err(e.key_pos, format!("ключ \"{}\" нельзя использовать вместе со stats", e.key), hint);
    }
}

pub(super) fn decode_stats_page(d: &mut Diags, node: &Node) -> Option<StatsPage> {
    let entries = fields(d, node, KEYS)?;
    let uri = required(d, entries, node.pos, "uri").and_then(|n| decode_uri(d, n));
    let title = match get(entries, "title") {
        Some(e) => line(d, &e.value).map(Some),
        None => Some(None),
    };
    let description = shown(d, get(entries, "description"));
    let node_name = shown(d, get(entries, "node"));
    let mut flag = |key: &str| get(entries, key).map_or(Some(false), |e| bool_value(d, &e.value));
    let (version, legends, public) = (flag("version"), flag("legends"), flag("public"));
    let refresh = match get(entries, "refresh") {
        Some(e) => typed(d, &e.value, value::parse_duration).and_then(|t| {
            if t.as_secs() == 0 {
                d.err(e.value.pos, "refresh: не чаще раза в секунду", None);
                return None;
            }
            Some(Some(t))
        }),
        None => Some(None),
    };
    let scope = match get(entries, "scope") {
        Some(e) => string_list(d, &e.value, "scope").and_then(|names| {
            let bad = names.iter().find(|(n, _)| n.is_empty() || n.len() > MAX_TEXT || has_ctl(n));
            if let Some((name, pos)) = bad {
                d.err(*pos, format!("scope: неверное имя \"{}\"", name.escape_debug()), None);
                return None;
            }
            Some(names.into_iter().map(|(name, _)| name).collect())
        }),
        None => Some(Vec::new()),
    };
    let admin = match get(entries, "admin") {
        Some(e) => decode_rule_list(d, &e.value).filter(|conds| {
            let bad = conds.iter().find(|c| !(c.text.starts_with("if ") || c.text.starts_with("unless ")));
            if let Some(c) = bad {
                d.err(Pos { line: c.line, col: c.col }, "admin: условие начинается с if или unless", Some("например \"if { http_auth_group(ops) admin }\"".into()));
            }
            bad.is_none()
        }),
        None => Some(Vec::new()),
    };
    Some(StatsPage {
        uri: uri?,
        title: title?,
        description: description?,
        node: node_name?,
        version: version?,
        refresh: refresh?,
        scope: scope?,
        legends: legends?,
        admin: admin?,
        public: public?,
        line: node.pos.line,
        col: node.pos.col,
    })
}

/// It goes into links and into `Location` as it is.
fn decode_uri(d: &mut Diags, node: &Node) -> Option<String> {
    let uri = text(d, node)?;
    let fits = |b: u8| (0x21..0x7f).contains(&b) && !matches!(b, b'"' | b'#' | b'<' | b'>' | b'\\');
    if !uri.starts_with('/') || uri.starts_with("//") || uri.len() > MAX_TEXT || !uri.bytes().all(fits) {
        d.err(node.pos, format!("stats: неверный uri \"{}\"", uri.escape_debug()), Some("путь от /, без пробелов, кавычек и #, например /haproxy?stats".into()));
        return None;
    }
    Some(uri.to_owned())
}

/// `true`, `false` or a text of its own.
fn shown(d: &mut Diags, entry: Option<&Entry>) -> Option<Shown> {
    let Some(e) = entry else { return Some(Shown::No) };
    match &e.value.kind {
        Kind::Scalar { text, quoted: false } if text == "true" => Some(Shown::Own),
        Kind::Scalar { text, quoted: false } if text == "false" => Some(Shown::No),
        _ => line(d, &e.value).map(Shown::Text),
    }
}

/// One line of text for the heading.
fn line(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?.trim();
    if t.is_empty() || t.len() > MAX_TEXT || has_ctl(t) {
        d.err(node.pos, format!("нужна одна строка до {MAX_TEXT} байт"), None);
        return None;
    }
    Some(t.to_owned())
}

/// A page that nobody has to log in for is there only when it says so, and it lets nobody change
/// anything.
pub(super) fn check(d: &mut Diags, sites: &[Site], listen: &ListenBlock) {
    for site in sites {
        let (front, front_acls) = listen.rules_before(site);
        for route in &site.routes {
            let Action::Stats(page) = &route.action else { continue };
            let at = Pos { line: page.line, col: page.col };
            if !StatsPage::may_be_at(&page.uri, &route.matcher.path) {
                d.err(at, format!("stats: ни один запрос к {} не подойдёт под path маршрута", page.uri), Some("страницу находят по uri, path не нужен".into()));
            }
            if stats_guard::is_guarded(site, route, front, front_acls) {
                continue;
            }
            if !page.public {
                d.err(at, "страница статистики открыта всем: ни входа, ни условия по адресу", Some("http_request: [\"auth realm Statistics unless { http_auth(<userlist>) }\"], или if: \"{ src 10.0.0.0/8 }\", или public: true, если так и надо. Правило должно касаться самой страницы: { path_beg /stats }, а не { path /stats }, иначе открыт /stats;csv".into()));
            }
            if !page.admin.is_empty() && !stats_guard::admin_is_guarded(page, &site.acls) {
                d.err(at, "stats: admin без входа: менять серверы мог бы кто угодно", Some("поставьте вход на страницу или условие по адресу в admin".into()));
            }
        }
    }
}
