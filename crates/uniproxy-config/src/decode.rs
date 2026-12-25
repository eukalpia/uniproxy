//! Схема и семантика: дерево узлов → `model::Config`.
//!
//! Правила:
//! - неизвестный ключ — ошибка с подсказкой (расстояние Левенштейна ≤ 2);
//! - каждый дочерний узел разбирается до того, как родитель решит, что делать дальше,
//!   поэтому все независимые ошибки собираются, а не только первая;
//! - значения, которые не удалось разобрать, пропускаются: результат всё равно
//!   отбрасывается, потому что ошибки есть.

mod backend;
mod cache;
mod captures;
mod check_rules;
mod compress;
mod cookie;
mod dns;
mod errors_pages;
mod fastcgi;
pub(crate) mod files;
mod global;
mod global_vars;
mod http_codes;
mod bandwidth;
mod hash;
mod http2;
mod http3;
mod health;
mod health_links;
mod server_check;
mod server_ids;
mod server_socket;
mod sockets;
mod listen;
mod log;
mod options;
mod proxy;
mod log_forward;
mod rings;
pub(crate) mod proxy_v2;
mod route;
mod rules;
mod site;
mod stick;
mod track;
mod tcp;
mod timeouts;
mod tls;
mod userlists;
mod util;
mod listen_opts;
mod mail;
mod peers;
mod proxy_from;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};

use self::bandwidth::decode_bandwidth;
use self::dns::decode_dns;
use self::fastcgi::{attach_checks, check_uses, decode_fastcgi_apps};
use self::health::decode_named_checks;
use self::errors_pages::decode_http_errors;
use self::rings::{check_ring_targets, decode_rings};
use self::log_forward::decode_log_forwards;
use self::global::{decode_api, decode_limits, decode_run, decode_server_state, decode_trusted_proxies};
use self::listen::{ListenBlock, Listener, check_listener_conflicts, decode_listen, match_sites};
use self::log::{DEFAULT_LOG_TAG, decode_log};
use self::mail::{check_references, decode_mailers};
use self::peers::{decode_peers, check_refs as check_peer_refs};
use self::site::decode_sites;
use self::stick::decode_stick_tables;
use self::tcp::decode_tcp_list;
use self::tls::decode_global_tls;
use self::userlists::decode_userlists;
use self::util::{fields, get};

const ROOT_KEYS: &[&str] =
    &["listen", "tls", "log", "limits", "checks", "sites", "tcp", "userlists", "run", "api", "server_state", "stick_tables", "bandwidth", "http_errors", "trusted_proxies", "dns", "fastcgi_apps", "rings", "log_forwards", "mailers", "peers", "set_vars", "http_err_codes", "http_fail_codes"];

/// Разбирает корень. Возвращает `None` только при ошибках (они уже записаны).
pub(crate) fn decode(root: &Node, d: &mut Diags) -> Option<Config> {
    let entries = fields(d, root, ROOT_KEYS)?;

    let listen_entry = get(entries, "listen");
    let listen_pos = listen_entry.map_or(root.pos, |e| e.value.pos);
    let mut listen = listen_entry.map_or_else(ListenBlock::default, |e| decode_listen(d, &e.value));
    let (tls, log, limits) = decode_global_blocks(d, entries);

    let trusted_proxies = match get(entries, "trusted_proxies") {
        Some(e) => decode_trusted_proxies(d, &e.value),
        None => Some(Trusted::default()),
    };
    let named = match get(entries, "checks") {
        Some(e) => decode_named_checks(d, &e.value),
        None => Vec::new(),
    };
    let sites_entry = get(entries, "sites");
    let mut sites = match sites_entry {
        Some(e) => decode_sites(d, &e.value, &named),
        None => Vec::new(),
    };
    let stick_tables = match get(entries, "stick_tables") {
        Some(e) => decode_stick_tables(d, &e.value),
        None => Vec::new(),
    };
    let bandwidth = match get(entries, "bandwidth") {
        Some(e) => decode_bandwidth(d, &e.value),
        None => Vec::new(),
    };
    let dns = match get(entries, "dns") {
        Some(e) => decode_dns(d, &e.value),
        None => Some(Dns::default()),
    };
    let api = match get(entries, "api") {
        Some(e) => decode_api(d, &e.value),
        None => Some(ApiConfig::default()),
    };
    let run = match get(entries, "run") {
        Some(e) => decode_run(d, &e.value),
        None => Some(RunAs::default()),
    };
    let server_state = match get(entries, "server_state") {
        Some(e) => decode_server_state(d, &e.value).map(Some),
        None => Some(None),
    };
    let userlists = match get(entries, "userlists") {
        Some(e) => decode_userlists(d, &e.value),
        None => Vec::new(),
    };
    let fastcgi_entry = get(entries, "fastcgi_apps");
    let fastcgi_apps = match fastcgi_entry {
        Some(e) => decode_fastcgi_apps(d, &e.value),
        None => Some(Vec::new()),
    };
    let tcp_entry = get(entries, "tcp");
    let mut tcp = match tcp_entry {
        Some(e) => decode_tcp_list(d, &e.value, &named, &tls.as_ref().map(|t| t.policy.clone()).unwrap_or_default()),
        None => Vec::new(),
    };

    let forwards_entry = get(entries, "log_forwards");
    let (log_forwards, forward_listeners) = match forwards_entry {
        Some(e) => decode_log_forwards(d, &e.value, listen.http3.as_ref().map(http3::listener)),
        None => (Vec::new(), Vec::new()),
    };

    let has_certs = tls.as_ref().is_some_and(|t| !t.certs.is_empty() || !t.crt_lists.is_empty() || t.default_cert.is_some());
    match_sites(d, &listen, sites_entry, &mut sites, has_certs);
    let web = [listen.http.listener().is_some(), listen.https.listener().is_some()];
    server_ids::check_names(d, &mut sites, &mut tcp, &mut listen.sockets, web);
    check_listeners(d, listen_pos, &listen, &sites, &tcp, forward_listeners);
    if forwards_entry.is_none() {
        check_not_empty(d, root, sites_entry, tcp_entry);
    }

    let http_errors = match get(entries, "http_errors") {
        Some(e) => decode_http_errors(d, &e.value),
        None => Vec::new(),
    };
    check_errorfiles(d, root, &sites, &http_errors);
    let rings = match get(entries, "rings") {
        Some(e) => decode_rings(d, &e.value).unwrap_or_default(),
        None => Vec::new(),
    };
    check_ring_targets(
        d,
        &rings,
        log.as_ref()
            .map(|l| l.targets.as_slice())
            .unwrap_or(&[])
            .iter()
            .chain(sites.iter().filter_map(|s| s.log.as_ref()).flat_map(|l| &l.targets))
            .chain(tcp.iter().filter_map(|(t, _)| t.log.as_ref()).flat_map(|l| &l.targets))
            .chain(log_forwards.iter().flat_map(|f| &f.targets)),
    );
    check_uses(d, fastcgi_apps.as_deref().unwrap_or(&[]), &sites);
    attach_checks(d, fastcgi_apps.as_deref().unwrap_or(&[]), &mut sites);
    track::check_tracks(d, &sites);
    let mailers = match get(entries, "mailers") {
        Some(e) => decode_mailers(d, &e.value),
        None => Vec::new(),
    };
    let peers = match get(entries, "peers") {
        Some(e) => decode_peers(d, &e.value),
        None => Vec::new(),
    };
    check_peer_refs(d, &peers, &stick_tables);
    let used_alerts = sites
        .iter()
        .flat_map(|s| &s.routes)
        .filter_map(|r| match &r.action {
            Action::Proxy(p) => p.alerts.as_ref(),
            Action::Redirect(_) => None,
        })
        .chain(tcp.iter().filter_map(|(t, _)| t.alerts.as_ref()));
    check_references(d, &mailers, used_alerts);
    let (tls, log, limits) = (tls?, log?, limits?);
    let global_vars = match get(entries, "set_vars") {
        Some(e) => global_vars::decode_global_vars(d, &e.value)?,
        None => Vec::new(),
    };
    let err = match get(entries, "http_err_codes") {
        Some(e) => http_codes::decode_codes(d, &e.value, http_codes::ERR),
        None => Some(http_codes::ERR),
    };
    let fail = match get(entries, "http_fail_codes") {
        Some(e) => http_codes::decode_codes(d, &e.value, http_codes::FAIL),
        None => Some(http_codes::FAIL),
    };
    let http_codes = HttpCodes { err: err?, fail: fail? };
    Some(Config {
        global_vars,
        http_codes,
        http_errors,
        listen: Listen {
            http: listen.http.listener().map(|l| l.addr.clone()),
            https: listen.https.listener().map(|l| l.addr.clone()),
            http3: listen.http3.map(|(l, _)| l),
            admin: listen.admin.map(|a| a.addr),
            admin_tls: listen.admin_tls,
            admin_names: listen.admin_names,
            http_opts: listen.sockets.http,
            https_opts: listen.sockets.https,
            admin_opts: listen.sockets.admin,
            acls: listen.acls,
            tcp_request: listen.tcp_request,
            quic_initial: listen.quic_initial,
        },
        tls,
        log,
        limits,
        trusted_proxies: trusted_proxies?,
        dns: dns?,
        sites,
        tcp: tcp.into_iter().map(|(t, _)| t).collect(),
        userlists,
        run: run?,
        api: api?,
        server_state: server_state?,
        stick_tables,
        bandwidth,
        fastcgi_apps: fastcgi_apps?,
        rings,
        log_forwards,
        mailers,
        peers,
    })
}

/// Блоки `tls`, `log` и `limits`. Без блока — значения по умолчанию.
fn decode_global_blocks(d: &mut Diags, entries: &[Entry]) -> (Option<GlobalTls>, Option<LogConfig>, Option<Limits>) {
    let tls = match get(entries, "tls") {
        Some(e) => decode_global_tls(d, &e.value),
        None => Some(GlobalTls::default()),
    };
    let log = match get(entries, "log") {
        Some(e) => decode_log(d, &e.value),
        None => Some(LogConfig {
            access: AccessLog::Stdout,
            format: LogFormat::Default,
            tcp_format: LogFormat::Default,
            error_format: LogFormat::Default,
            separate_errors: false,
            tag: DEFAULT_LOG_TAG.to_string(),
            targets: Vec::new(),
            send_hostname: SendHostname::Default,
            format_sd: None,
        }),
    };
    let limits = match get(entries, "limits") {
        Some(e) => decode_limits(d, &e.value),
        None => Some(Limits::default()),
    };
    (tls, log, limits)
}

/// Конфликты портов слушателей: http, https, admin, затем tcp в порядке объявления. Порты
/// сайтов по умолчанию считаются, только если их откроют: без сайтов — ни один, без TLS — `:80`.
fn check_listeners(d: &mut Diags, listen_pos: Pos, listen: &ListenBlock, sites: &[Site], tcp: &[(TcpListener, Pos)], logs: Vec<(Listener, Pos)>) {
    let opened = |l: &&Listener, used: bool| used || l.pos.is_some();
    let http = listen.http.listener().filter(|l| opened(l, !sites.is_empty()));
    let https = listen.https.listener().filter(|l| opened(l, sites.iter().any(|s| s.tls != TlsMode::Off)));
    let mut listeners: Vec<(Listener, Pos)> =
        http.into_iter().chain(https).chain(&listen.admin).map(|l| (l.clone(), listen_pos)).collect();
    for (t, pos) in tcp {
        listeners.push((
            Listener {
                addr: t.listen.clone(),
                pos: Some(*pos),
                default_label: None,
            },
            *pos,
        ));
    }
    listeners.extend(logs);
    check_listener_conflicts(&listeners, d);
}

fn check_not_empty(d: &mut Diags, root: &Node, sites_entry: Option<&Entry>, tcp_entry: Option<&Entry>) {
    // Пустой конфиг: нет ни сайтов, ни TCP. Смотрим на исходный текст, а не на результат,
    // чтобы не плодить вторичные ошибки.
    let sites_given = match sites_entry {
        None => false,
        Some(e) => {
            e.value.had_invalid_keys || !matches!(&e.value.kind, Kind::Map(v) if v.is_empty())
        }
    };
    let tcp_given = match tcp_entry {
        None => false,
        Some(e) => !matches!(&e.value.kind, Kind::Seq(v) if v.is_empty()),
    };
    if !sites_given && !tcp_given {
        d.err(
            root.pos,
            "конфиг должен описывать хотя бы один сайт или tcp-listener",
            None,
        );
    }
}

/// `errorfiles` сайта должен ссылаться на объявленную секцию `http_errors`.
fn check_errorfiles(d: &mut Diags, root: &Node, sites: &[Site], http_errors: &[HttpErrors]) {
    for site in sites.iter() {
        if let Some(name) = &site.errorfiles
            && !http_errors.iter().any(|s| &s.name == name)
        {
            d.err(root.pos, format!("сайт \"{}\": секция http_errors \"{name}\" не объявлена", site.host), None);
        }
    }
}
