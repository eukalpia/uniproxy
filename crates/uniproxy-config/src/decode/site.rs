//! Сайты: блок `sites`, хосты и поля сайта.

use std::collections::HashMap;
use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value::{self, ValueError};
use super::log::decode_site_log;
use super::max_body::decode_max_body;
use super::mail::{AlertsPatch, decode_alerts};

use super::cache::decode_cache;
use super::captures::{decode_captures, decode_unique_id};
use super::charset::{Of, decode_charset};
use super::compress::{decode_compress, decode_decompress};
use super::bandwidth::limits_first;
use super::errors_pages::decode_error_entries;
use super::files::{check_context, decode_files, file_only};
use super::options::decode_site_options;
use super::proxy::decode_proxy;
use super::replace::decode_replace;
use super::signed::decode_signed;
use super::ssi::decode_ssi;
use super::health::Named;
use super::listen::ListenBlock;
use super::listen_more::{listener_name, repeated, split_key};
use super::route::decode_routes;
use super::rules::{decode_acls, decode_header_rules, decode_rule_list};
use super::forward_auth::decode_forward_auth;
use super::spoe::decode_spoe_refs;
use super::tls::{decode_client_auth, decode_site_tls};
use super::tracing::decode_trace_use;
use super::util::{block, fields, get, text, typed, valid_ident};
use super::visitor_id::decode_visitor_id;

const SITE_KEYS: &[&str] = &[
    "to", "files", "balance", "hash", "health", "timeouts", "backend_tls", "server_socket", "routes", "tls", "rate_limit", "bandwidth", "http", "response_headers", "acls", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "be_unpublished", "force_be_switch", "stick", "allbackups", "abort_on_close", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay", "max_keep_alive_queue", "checkcache",
    "http_request", "http_response", "http_after_response", "compress", "decompress", "cache", "client_auth", "errorfiles", "errors",
    "unique_id", "captures", "options", "fastcgi", "uwsgi", "scgi", "log", "alerts", "spoe", "forward_auth", "tracing", "max_body", "mirror", "replace", "signed", "ssi", "visitor_id", "charset",
];

const WILDCARD_HINT: &str = "например \"*.example.com\", или просто \"*\" для всех остальных хостов";
const HOST_HINT: &str = "допустимы буквы, цифры, дефис и точки; шаблон: \"*.example.com\"";

/// Приводит имя хоста к нижнему регистру и проверяет шаблон.
fn normalize_host(raw: &str) -> Result<String, ValueError> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains('*') {
        let rest = lower.strip_prefix("*.").unwrap_or("");
        if lower == "*" {
            return Ok(lower); // все хосты, которых нет у других сайтов
        }
        if lower.starts_with("*.") && !rest.contains('*') && value::is_host_name(rest) {
            return Ok(lower);
        }
        return Err(ValueError {
            message: "\"*\" допустим только в начале имени хоста".into(),
            hint: Some(WILDCARD_HINT.into()),
        });
    }
    if value::is_host_name(&lower) {
        Ok(lower)
    } else {
        Err(ValueError {
            message: format!("неверное имя хоста \"{raw}\""),
            hint: Some(HOST_HINT.into()),
        })
    }
}

pub(super) fn decode_sites(d: &mut Diags, node: &Node, named: &[Named], listen: &ListenBlock) -> Vec<Site> {
    let Some(entries) = block(d, node) else {
        return Vec::new();
    };
    let mut seen: HashMap<String, Pos> = HashMap::new();
    let mut sites = Vec::new();
    for entry in entries {
        let (host, listener) = split_key(&entry.key);
        let (host, listener) = match normalize_host(host).and_then(|h| Ok((h, listener.map(listener_name).transpose()?))) {
            Ok(both) => both,
            Err(e) => {
                d.err(entry.key_pos, e.message, e.hint);
                continue;
            }
        };
        let key = listener.as_ref().map_or_else(|| host.clone(), |l| format!("{host}@{l}"));
        if let Some(first) = seen.get(&key) {
            repeated(d, entry.key_pos, &key, *first);
            continue;
        }
        seen.insert(key, entry.key_pos);
        let has_tls = listen.may_have_tls(listener.as_deref());
        if let Some(site) = decode_site(d, host, entry.key_pos, &entry.value, (named, has_tls)) {
            sites.push(Site { listener, ..site });
        }
    }
    sites
}

/// `timeouts: { tarpit }` of a site with `routes`: the only timeout a site has of its own.
fn decode_site_timeouts(d: &mut Diags, node: &Node) -> Option<Duration> {
    let entries = fields(d, node, &["tarpit"])?;
    match get(entries, "tarpit") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(Timeouts::DEFAULT_TARPIT),
    }
}

/// `has_tls`: the address that the site is served at may have it.
fn decode_site(d: &mut Diags, host: String, key_pos: Pos, node: &Node, (named, has_tls): (&[Named], bool)) -> Option<Site> {
    let entries = fields(d, node, SITE_KEYS)?;
    let to = get(entries, "to");
    let routes_entry = get(entries, "routes");
    let files_entry = get(entries, "files");
    check_site_targets(d, key_pos, entries, to, routes_entry, files_entry);
    if let (Some(f), None) = (files_entry, routes_entry) {
        check_context(d, entries, &f.value, to.is_some(), false);
    }
    let files = match files_entry {
        Some(e) => decode_files(d, &e.value).map(Some),
        None => Some(None),
    };
    let files_ok = files.is_some();
    let files = files.flatten();

    let tls = match get(entries, "tls") {
        Some(e) => decode_site_tls(d, &e.value),
        None => Some((TlsMode::Auto { section: super::acme::DEFAULT.into() }, None)),
    };
    let (tls, dns_provider) = tls.map_or((None, None), |(tls, provider)| (Some(tls), provider));
    let rate_limit = match get(entries, "rate_limit") {
        Some(e) => typed(d, &e.value, value::parse_rate).map(Some),
        None => Some(None),
    };
    let http = match get(entries, "http") {
        Some(e) => typed(d, &e.value, value::parse_http_mode),
        None => Some(HttpMode::Redirect),
    };
    let site_response = match get(entries, "response_headers") {
        Some(e) => decode_header_rules(d, &e.value),
        None => Some(HeaderRules::default()),
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let site_req = match get(entries, "http_request") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let site_req = limits_first(d, entries, "", site_req);
    let site_resp = match get(entries, "http_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let charset = decode_charset(d, get(entries, "charset"), Of::Site);
    let site_after = match get(entries, "http_after_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let visitor = decode_visitor_id(d, get(entries, "visitor_id"), has_tls && !matches!(tls, Some(TlsMode::Off)));
    // With `to` the site's alerts are read by the one route, as its own keys; with `routes` they
    // are inherited by each route that has none of its own.
    let site_alerts = match (routes_entry, get(entries, "alerts")) {
        (Some(_), Some(e)) => decode_alerts(d, &e.value),
        _ => Some(AlertsPatch::default()),
    };
    let routes = decode_site_routes(d, &host, entries, to, routes_entry, named, &site_alerts?, files);
    let compress = match get(entries, "compress") {
        Some(e) => decode_compress(d, &e.value),
        None => Some(None),
    };
    let decompress = match get(entries, "decompress") {
        Some(e) => decode_decompress(d, &e.value),
        None => Some(None),
    };
    let cache = match get(entries, "cache") {
        Some(e) => decode_cache(d, &e.value).map(Some),
        None => Some(None),
    };
    let client_auth = match get(entries, "client_auth") {
        Some(e) => decode_client_auth(d, &e.value).map(Some),
        None => Some(None),
    };
    let errorfiles = decode_errorfiles(d, entries);
    let errors = match get(entries, "errors") {
        Some(e) => decode_error_entries(d, &e.value),
        None => Some(Vec::new()),
    };
    let unique_id = match get(entries, "unique_id") {
        Some(e) => decode_unique_id(d, &e.value).map(Some),
        None => Some(None),
    };
    let captures = match get(entries, "captures") {
        Some(e) => decode_captures(d, &e.value),
        None => Some(Captures::default()),
    };
    let options = match get(entries, "options") {
        Some(e) => decode_site_options(d, &e.value),
        None => Some(SiteOptions::default()),
    };
    let log = match get(entries, "log") {
        Some(e) => decode_site_log(d, &e.value).map(Some),
        None => Some(None),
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
    let site_tarpit = decode_site_tarpit(d, entries, routes_entry, &routes);
    if !files_ok {
        return None;
    }
    let visitor = visitor?;
    if let (Some(e), Some(TlsMode::Off)) = (get(entries, "client_auth"), &tls) {
        d.err(e.key_pos, "client_auth вместе с tls: off: без TLS сертификат клиента не показать", None);
    }
    if let (Some(e), Some(TlsMode::Internal)) = (get(entries, "tls"), &tls)
    {
        // (A client that asks for an address names nothing in its handshake.)
        if host == "*" || host.parse::<std::net::IpAddr>().is_ok() {
            d.err(e.value.pos, format!("tls: internal: сертификат выдаётся на имя, а у сайта \"{host}\" его нет"), Some("дайте сайту имя, например app.internal, или tls: { cert, key }".into()));
        } else if host.strip_prefix("*.").is_some_and(|rest| !rest.contains('.')) {
            d.err(e.value.pos, format!("tls: internal: сертификат на \"{host}\" клиенты не примут: за звёздочкой нужно хотя бы два имени"), Some("например \"*.apps.internal\", или отдельный сайт на каждое имя".into()));
        }
    }
    if let (Some(e), Some(TlsMode::OnDemand { .. })) = (get(entries, "tls"), &tls)
        && host.parse::<std::net::IpAddr>().is_ok()
    {
        d.err(e.value.pos, format!("tls: on_demand: сертификат выдаётся на имя, а у сайта \"{host}\" его нет"), None);
    }
    Some(Site {
        log: log?,
        spoe: spoe?,
        forward_auth: forward_auth?,
        tracing: tracing?,
        max_body: max_body?,
        replace: replace?,
        signed: signed?,
        ssi: ssi?,
        tarpit: site_tarpit,
        errorfiles: errorfiles?,
        errors: errors?,
        unique_id: unique_id?,
        captures: captures?,
        options: options?,
        compress: compress?,
        decompress: decompress?,
        cache: cache?,
        client_auth: client_auth?,
        host,
        listener: None,
        tls: tls?,
        dns_provider,
        rate_limit: rate_limit?,
        routes: routes?,
        http: http?,
        response_headers: site_response?,
        acls: acls?,
        http_request: visitor.request.into_iter().chain(site_req?).collect(),
        http_response: site_resp?.into_iter().chain(charset?).collect(),
        http_after_response: site_after?.into_iter().chain(visitor.after).collect(),
    })
}

/// Сайт задаёт либо `to` (один маршрут), либо `routes`, но не оба сразу; `files` — то же, что
/// `to`, но без серверов, и вместе с `routes` тоже нельзя. Пустой сайт — ошибка.
/// С `routes` ключи, которые живут в маршруте, на уровне сайта запрещены.
fn check_site_targets(
    d: &mut Diags,
    key_pos: Pos,
    entries: &[Entry],
    to: Option<&Entry>,
    routes_entry: Option<&Entry>,
    files_entry: Option<&Entry>,
) {
    match (to, routes_entry) {
        (Some(_), Some(_)) => {
            d.err(key_pos, "to и routes нельзя использовать вместе", None);
        }
        (None, None) if files_entry.is_none() => {
            d.err(key_pos, "сайт должен содержать to, files или routes", None);
        }
        _ => {}
    }
    if let (Some(f), Some(_)) = (files_entry, routes_entry) {
        d.err(f.key_pos, "files и routes нельзя использовать вместе", None);
    }
    if routes_entry.is_some() {
        for key in ["balance", "hash", "health", "backend_tls", "server_socket", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "be_unpublished", "force_be_switch", "stick", "allbackups", "abort_on_close", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay", "max_keep_alive_queue", "checkcache", "fastcgi", "uwsgi", "scgi", "mirror"] {
            if let Some(e) = get(entries, key) {
                d.err(e.key_pos, format!("ключ \"{key}\" задаётся в маршруте, когда у сайта есть routes"), None);
            }
        }
    }
}

/// Маршруты сайта: `to` и/или `files` дают один маршрут на все пути, `routes` — список.
#[allow(clippy::too_many_arguments)]
fn decode_site_routes(
    d: &mut Diags,
    host: &str,
    entries: &[Entry],
    to: Option<&Entry>,
    routes_entry: Option<&Entry>,
    named: &[Named],
    site_alerts: &AlertsPatch,
    files: Option<Files>,
) -> Option<Vec<Route>> {
    if let Some(r) = routes_entry {
        return decode_routes(d, host, &r.value, named, site_alerts);
    }
    // Shorthand: `to` (with `balance`, `health`, `timeouts`) is one route for every path.
    let action = match to {
        Some(t) => decode_proxy(d, entries, t, named, &AlertsPatch::default(), files),
        None => files.and_then(|f| file_only(d, entries, f)),
    }?;
    let mut route = Route::of(action);
    let copies = super::mirror::attach(d, entries, named, &mut route, (host, 0))?;
    Some(std::iter::once(route).chain(copies).collect())
}

/// `errorfiles`: имя секции `http_errors` или ничего.
fn decode_errorfiles(d: &mut Diags, entries: &[Entry]) -> Option<Option<String>> {
    match get(entries, "errorfiles") {
        Some(e) => match text(d, &e.value) {
            Some(t) if valid_ident(t) => Some(Some(t.to_string())),
            Some(t) => {
                d.err(e.value.pos, format!("неверное имя секции \"{t}\""), None);
                None
            }
            None => None,
        },
        None => Some(None),
    }
}

/// Таймаут `tarpit` сайта. При `to` — значение маршрута, который и так использует правила;
/// при `routes` — блок `timeouts` сайта (только tarpit).
fn decode_site_tarpit(
    d: &mut Diags,
    entries: &[Entry],
    routes_entry: Option<&Entry>,
    routes: &Option<Vec<Route>>,
) -> Duration {
    // `timeouts.tarpit` of the site's own rules. Shorthand (`to` and/or `files`): the one route's
    // value, which the route's rules use too. With `routes`: the site's `timeouts` block (tarpit only).
    match routes_entry {
        None => routes
            .as_ref()
            .and_then(|r| r.first())
            .and_then(|r| match &r.action {
                Action::Proxy(p) => Some(p.timeouts.tarpit),
                _ => None,
            })
            .unwrap_or(Timeouts::DEFAULT_TARPIT),
        Some(_) => match get(entries, "timeouts") {
            Some(e) => decode_site_timeouts(d, &e.value).unwrap_or(Timeouts::DEFAULT_TARPIT),
            None => Timeouts::DEFAULT_TARPIT,
        },
    }
}
