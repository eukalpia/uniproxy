//! Маршруты: пути, методы, перенаправления и условия.

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value::ValueError;

use super::bandwidth::limits_first;
use super::charset::{Of, decode_charset};
use super::files::{check_context, decode_files, file_only};
use super::forward_auth::decode_forward_auth;
use super::track::name_token;
use super::health::Named;
use super::mail::AlertsPatch;
use super::max_body::decode_max_body;
use super::proxy::decode_proxy;
use super::replace::decode_replace;
use super::signed::decode_signed;
use super::ssi::decode_ssi;
use super::rules::{decode_header_rules, decode_matchers, decode_route_condition, decode_rule_list};
use super::spoe::decode_spoe_refs;
use super::stats_page::{self, decode_stats_page};
use super::tracing::decode_trace_use;
use super::util::{LIST_MSG, bool_value, fields, get, null_error, parse_count, plain_typed, required, text};

const ROUTE_KEYS: &[&str] = &[
    "name", "id", "guid", "path", "methods", "header", "query", "if", "unless", "by_name", "use_route", "to", "files", "redirect", "balance", "hash", "health", "timeouts", "backend_tls", "server_socket", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "be_unpublished", "force_be_switch", "stick", "allbackups", "abort_on_close", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay", "max_keep_alive_queue", "server_state", "checkcache",
    "headers", "response_headers", "http_request", "http_response", "http_after_response", "fastcgi", "uwsgi", "scgi", "bandwidth", "alerts", "spoe", "forward_auth", "tracing", "stats", "max_body", "mirror", "replace", "signed", "ssi", "charset",
];

/// What goes with `use_route`.
const USE_KEYS: &[&str] = &["name", "path", "methods", "header", "query", "if", "unless", "use_route"];

const REDIRECT_KEYS: &[&str] = &["to", "code"];

pub(super) fn decode_routes(d: &mut Diags, host: &str, node: &Node, named: &[Named], site_alerts: &AlertsPatch) -> Option<Vec<Route>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список routes пуст", None);
        return None;
    }
    let mut routes: Vec<(Route, Pos)> = Vec::new();
    let mut copies = Vec::new();
    for item in items {
        let Some((mut route, pos)) = decode_route(d, item, named, site_alerts) else {
            continue;
        };
        if let Some((_, first)) = routes.iter().find(|(r, _)| *r == route) {
            d.err(
                pos,
                "идентичный маршрут уже объявлен в этом сайте",
                Some(first_at(*first)),
            );
            continue;
        }
        if let Kind::Map(entries) = &item.kind {
            copies.extend(super::mirror::attach(d, entries, named, &mut route, (host, routes.len())).flatten());
        }
        routes.push((route, pos));
    }
    Some(routes.into_iter().map(|(r, _)| r).chain(copies).collect())
}

/// `use_route: <имя>` или `use_route: "%[...]"`.
fn decode_use_route(d: &mut Diags, node: &Node) -> Option<Action> {
    let t = text(d, node)?.trim();
    if t.is_empty() {
        d.err(node.pos, "use_route: нужно имя маршрута или формат %[...]", None);
        return None;
    }
    Some(Action::Use(RuleText { text: t.to_string(), file: d.file().to_string(), line: node.pos.line, col: node.pos.col }))
}

fn decode_route(d: &mut Diags, node: &Node, named: &[Named], site_alerts: &AlertsPatch) -> Option<(Route, Pos)> {
    let entries = fields(d, node, ROUTE_KEYS)?;
    let pos = node.pos;
    let to = get(entries, "to");
    let redirect = get(entries, "redirect");
    let files_entry = get(entries, "files");
    let used = get(entries, "use_route");
    if used.is_some() {
        for e in entries.iter().filter(|e| !USE_KEYS.contains(&e.key.as_str())) {
            d.err(e.key_pos, format!("ключ \"{}\" нельзя использовать вместе с use_route", e.key), Some("всё остальное задаёт маршрут, который здесь назван".into()));
        }
    }
    let stats = get(entries, "stats").filter(|_| used.is_none());
    if stats.is_some() {
        stats_page::check_keys(d, entries);
    }
    match (to, redirect, files_entry) {
        _ if used.is_some() || stats.is_some() => {}
        (Some(_), Some(_), _) => {
            d.err(pos, "to и redirect нельзя использовать вместе", None);
            return None;
        }
        (_, Some(_), Some(f)) => {
            d.err(f.key_pos, "files и redirect нельзя использовать вместе", None);
            return None;
        }
        (None, None, None) => {
            d.err(pos, "маршрут должен содержать to, files, redirect, use_route или stats", None);
            return None;
        }
        _ => {}
    }

    let name = match get(entries, "name") {
        Some(e) => name_token(d, &e.value, "маршрута").map(|n| {
            Some(RouteName { name: n, line: e.value.pos.line, col: e.value.pos.col })
        }),
        None => Some(None),
    };
    let by_name = match get(entries, "by_name") {
        Some(e) if text(d, &e.value) == Some("only") => Some(ByName::Only),
        Some(e) => bool_value(d, &e.value).map(|yes| if yes { ByName::Yes } else { ByName::No }),
        None => Some(ByName::No),
    };
    if by_name.is_some_and(|b| b != ByName::No) && get(entries, "name").is_none() {
        d.err(pos, "by_name без name: маршрут нечем назвать", None);
        return None;
    }
    let path = match get(entries, "path") {
        Some(e) => decode_path(d, &e.value),
        None => Some(PathMatch::Prefix(String::new())),
    };
    let methods = match get(entries, "methods") {
        Some(e) => decode_methods(d, &e.value),
        None => Some(Vec::new()),
    };
    let headers = decode_matchers(d, get(entries, "header"), true);
    let query = decode_matchers(d, get(entries, "query"), false);
    let cond = decode_route_condition(d, entries);
    if let Some(f) = files_entry {
        // A path with an error of its own is not told of twice.
        let prefix = path.as_ref().is_none_or(|p| matches!(p, PathMatch::Prefix(p) if !p.is_empty()));
        check_context(d, entries, &f.value, to.is_some(), prefix);
    }
    let files = match files_entry {
        Some(e) => decode_files(d, &e.value).map(Some),
        None => Some(None),
    };
    let files_ok = files.is_some();
    let files = files.flatten();

    let action = match redirect {
        _ if used.is_some() => used.and_then(|e| decode_use_route(d, &e.value)),
        _ if stats.is_some() => stats.and_then(|e| decode_stats_page(d, &e.value)).map(Action::Stats),
        Some(r) => {
            for key in ["balance", "hash", "health", "timeouts", "headers", "backend_tls", "server_socket", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "be_unpublished", "force_be_switch", "stick", "allbackups", "abort_on_close", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay", "max_keep_alive_queue", "server_state", "checkcache", "fastcgi", "uwsgi", "scgi", "bandwidth", "alerts", "mirror", "replace"] {
                if let Some(e) = get(entries, key) {
                    d.err(
                        e.key_pos,
                        format!("ключ \"{key}\" нельзя использовать вместе с redirect"),
                        None,
                    );
                }
            }
            decode_redirect(d, &r.value).map(Action::Redirect)
        }
        None => match to {
            Some(t) => decode_proxy(d, entries, t, named, site_alerts, files),
            None => files.and_then(|f| file_only(d, entries, f)),
        },
    };

    let rules = match (redirect, get(entries, "headers")) {
        (None, Some(e)) => decode_header_rules(d, &e.value),
        _ => Some(HeaderRules::default()),
    };
    let response_rules = match get(entries, "response_headers") {
        Some(e) => decode_header_rules(d, &e.value),
        None => Some(HeaderRules::default()),
    };
    let route_req = match get(entries, "http_request") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let route_req = limits_first(d, entries, "", route_req);
    let route_resp = match get(entries, "http_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let charset = decode_charset(d, get(entries, "charset"), Of::Route);
    let route_after = match get(entries, "http_after_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let spoe = match get(entries, "spoe") {
        Some(e) => decode_spoe_refs(d, &e.value),
        None => Some(Vec::new()),
    };
    let forward_auth = match get(entries, "forward_auth") {
        Some(e) => decode_forward_auth(d, &e.value),
        None => Some(AuthUse::Unset),
    };

    let tracing = match get(entries, "tracing") {
        Some(e) => decode_trace_use(d, &e.value).map(Some),
        None => Some(None),
    };

    let max_body = match get(entries, "max_body") {
        Some(e) => decode_max_body(d, &e.value).map(Some),
        None => Some(None),
    };

    let replace = match get(entries, "replace") {
        Some(e) => decode_replace(d, &e.value).map(Some),
        None => Some(None),
    };
    let signed = match get(entries, "signed") {
        Some(e) => decode_signed(d, &e.value).map(Some),
        None => Some(None),
    };
    let ssi = match get(entries, "ssi") {
        Some(e) => decode_ssi(d, &e.value).map(Some),
        None => Some(None),
    };

    if !files_ok {
        return None;
    }
    Some((
        Route {
            name: name?,
            by_name: by_name?,
            matcher: Matcher {
                path: path?,
                methods: methods?,
                headers: headers?,
                query: query?,
                cond: cond?,
            },
            action: action?,
            headers: rules?,
            response_headers: response_rules?,
            http_request: route_req?,
            http_response: route_resp?.into_iter().chain(charset?).collect(),
            http_after_response: route_after?,
            spoe: spoe?,
            forward_auth: forward_auth?,
            tracing: tracing?,
            max_body: max_body?,
            mirror: None,
            replace: replace?,
            signed: signed?,
            ssi: ssi?,
            for_copies: false,
        },
        pos,
    ))
}

fn decode_path(d: &mut Diags, node: &Node) -> Option<PathMatch> {
    let p = text(d, node)?;
    if !p.starts_with('/') {
        d.err(node.pos, "путь должен начинаться с \"/\"", None);
        return None;
    }
    if p.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '?' || c == '#')
    {
        d.err(
            node.pos,
            format!("недопустимые символы в пути: \"{p}\""),
            None,
        );
        return None;
    }
    let stars = p.matches('*').count();
    if stars == 0 {
        return Some(PathMatch::Exact(p.to_string()));
    }
    if stars == 1 && p.ends_with("/*") {
        return Some(PathMatch::Prefix(p[..p.len() - 2].to_string()));
    }
    d.err(
        node.pos,
        "\"*\" допустим только как последний сегмент: /v1/*",
        None,
    );
    None
}

fn decode_methods(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список methods пуст", None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let Some(m) = text(d, item) else { continue };
        if !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()) {
            out.push(m.to_string());
        } else {
            d.err(
                item.pos,
                format!("метод должен быть заглавными латинскими буквами: \"{m}\""),
                None,
            );
        }
    }
    Some(out)
}

fn decode_redirect(d: &mut Diags, node: &Node) -> Option<Redirect> {
    let entries = fields(d, node, REDIRECT_KEYS)?;
    let to = match required(d, entries, node.pos, "to") {
        Some(n) => {
            let t = text(d, n);
            match t {
                Some(url) if is_http_url(url) => Some(url.to_string()),
                Some(_) => {
                    d.err(
                        n.pos,
                        "адрес редиректа должен начинаться с http:// или https://",
                        None,
                    );
                    None
                }
                None => None,
            }
        }
        None => None,
    };
    let code = match get(entries, "code") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", parse_redirect_code),
        None => Some(302),
    };
    Some(Redirect {
        to: to?,
        code: code?,
    })
}

pub(super) fn is_http_url(s: &str) -> bool {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    match rest {
        Some(r) => !r.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control()),
        None => false,
    }
}

fn parse_redirect_code(s: &str) -> Result<u16, ValueError> {
    let n = parse_count(s)?;
    match n {
        301 | 302 | 303 | 307 | 308 => Ok(n as u16),
        _ => Err(ValueError {
            message: "код редиректа должен быть одним из 301, 302, 303, 307, 308".into(),
            hint: None,
        }),
    }
}
