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
mod command_sockets;
mod charset;
mod check_rules;
mod compress;
mod cookie;
mod dns;
mod log_profile;
mod errors_pages;
mod fastcgi;
pub(crate) mod files;
mod forward_auth;
mod global;
mod global_vars;
mod http_codes;
mod bandwidth;
mod hash;
mod http2;
mod http3;
mod health;
mod health_external;
mod health_links;
mod health_udp;
mod server_check;
mod server_ids;
mod server_resolve;
mod server_socket;
mod signed;
mod sockets;
mod listen;
mod log;
mod loggers;
mod options;
mod proxy;
mod log_forward;
mod rings;
pub(crate) mod proxy_v2;
mod route;
mod rules;
mod site;
mod spoe;
mod ssi;
mod stats_page;
mod stick;
mod track;
mod use_route;
mod tcp;
mod tcp_pool;
mod tcp_routes;
mod timeouts;
mod tls;
mod tracing;
mod udp;
mod acme;
mod acme_dns;
mod userlists;
mod util;
mod listen_more;
mod listen_opts;
mod mail;
mod max_body;
mod mirror;
mod replace;
mod peers;
mod proxy_from;
mod visitor_id;
mod vrrp;

pub(crate) use cache::CACHEABLE;

use std::collections::HashMap;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};

use self::bandwidth::decode_bandwidth;
use self::dns::{decode_dns, decode_resolvers};
use self::log_profile::decode_log_profiles;
use self::loggers::{check_logger_names, decode_loggers};
use self::fastcgi::{attach_checks, check_uses, decode_fastcgi_apps};
use self::health::decode_named_checks;
use self::errors_pages::decode_http_errors;
use self::rings::{check_ring_targets, decode_rings};
use self::log_forward::decode_log_forwards;
use self::global::{decode_api, decode_limits, decode_run, decode_server_state, decode_stats_file, decode_trusted_proxies};
use self::listen::{CertSources, ListenBlock, Listener, check_listener_conflicts, decode_listen, match_sites};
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
    &["listen", "tls", "acme", "log", "limits", "checks", "sites", "tcp", "userlists", "run", "api", "server_state", "stats_file", "stick_tables", "bandwidth", "http_errors", "trusted_proxies", "dns", "resolvers", "log_profiles", "loggers", "fastcgi_apps", "rings", "log_forwards", "mailers", "peers", "vrrp", "set_vars", "http_err_codes", "http_fail_codes", "spoe", "tracing", "udp", "snippets"];

/// Early data comes with a session that is used once, so the process has to keep it itself.
fn check_early_data(d: &mut Diags, listen: &ListenBlock, pos: Pos, policy: &TlsPolicy) {
    let wanted = listen.sockets.https.early_data || listen.http3.as_ref().is_some_and(|(l, _)| l.early_data) || listen.more.iter().any(|(l, _)| l.opts.early_data);
    let why = match policy {
        _ if !wanted => return,
        p if p.max_version < TlsVersion::Tls13 => "tls.max_version: \"1.2\" (ранние данные есть только в TLS 1.3)",
        p if p.ticket_keys.is_some() => "tls.ticket_keys: билет, который открывают несколько процессов, можно предъявить каждому, и запрос выполнился бы несколько раз",
        p if p.session_cache == 0 => "tls.session_cache: 0: сессию для ранних данных негде хранить",
        _ => return,
    };
    d.err(pos, format!("early_data не работает вместе с {why}"), Some("уберите одно из двух".into()));
}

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
        Some(e) => decode_sites(d, &e.value, &named, &listen),
        None => Vec::new(),
    };
    let acme = match get(entries, "acme") {
        Some(e) => self::acme::decode_sections(d, &e.value),
        None => Vec::new(),
    };
    if let Some(e) = sites_entry {
        check_site_sections(d, &e.value, &sites, &acme);
        check_on_demand(d, &e.value, &sites, tls.as_ref());
    }
    self::cache::check_disks(d, sites_entry.map(|e| &e.value));
    if let (Some(t), Some(e)) = (&tls, get(entries, "tls")) {
        self::acme::check_ips(d, &e.value, t, &acme);
        for entry in &t.crt_store {
            if entry.section != self::acme::DEFAULT && !acme.iter().any(|a| a.name == entry.section) {
                d.err(e.value.pos, format!("crt_store: нет секции acme.{}", entry.section), Some("объявите её в блоке acme".into()));
            }
        }
    }
    if let Some(t) = &tls {
        check_acme_names(d, sites_entry.map(|e| &e.value), &sites, get(entries, "tls").map(|e| &e.value), t);
    }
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
    let resolvers = match get(entries, "resolvers") {
        Some(e) => decode_resolvers(d, &e.value),
        None => Some(Vec::new()),
    };
    let loggers = match get(entries, "loggers") {
        Some(e) => decode_loggers(d, &e.value),
        None => Some(Vec::new()),
    };
    let log_profiles = match get(entries, "log_profiles") {
        Some(e) => decode_log_profiles(d, &e.value),
        None => Some(Vec::new()),
    };
    let api = match get(entries, "api") {
        Some(e) => decode_api(d, &e.value),
        None => Some(ApiConfig::default()),
    };
    let run = match get(entries, "run") {
        Some(e) => decode_run(d, &e.value),
        None => Some(RunAs::default()),
    };
    if run.as_ref().is_some_and(|run| run.external_checks.is_none()) {
        health_external::check_allowed(d, entries);
    }
    let server_state = match get(entries, "server_state") {
        Some(e) => decode_server_state(d, &e.value).map(Some),
        None => Some(None),
    };
    let stats_file = match get(entries, "stats_file") {
        Some(e) => decode_stats_file(d, &e.value).map(Some),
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
    let spoe = match get(entries, "spoe") {
        Some(e) => spoe::decode_spoe(d, &e.value),
        None => Some(Vec::new()),
    };
    let tracing = match get(entries, "tracing") {
        Some(e) => tracing::decode_tracing(d, &e.value).map(Some),
        None => Some(None),
    };
    if get(entries, "tracing").is_none()
        && let Some(e) = sites_entry
    {
        tracing::check_uses(d, &e.value);
    }
    let tcp_entry = get(entries, "tcp");
    let mut tcp = match tcp_entry {
        Some(e) => decode_tcp_list(d, &e.value, &named, &tls.as_ref().map(|t| t.policy.clone()).unwrap_or_default()),
        None => Vec::new(),
    };
    let udp_entry = get(entries, "udp");
    let udp = match udp_entry {
        Some(e) => udp::decode_udp_list(d, &e.value, &named),
        None => Vec::new(),
    };

    let forwards_entry = get(entries, "log_forwards");
    let (log_forwards, for_logs) = match forwards_entry {
        Some(e) => decode_log_forwards(d, &e.value),
        None => Default::default(),
    };
    udp::check_ports(d, listen.http3.iter().map(http3::listener).chain(for_logs.udp).collect(), &udp);

    let shared = tls.as_ref().is_some_and(|t| !t.certs.is_empty() || !t.crt_lists.is_empty() || t.default_cert.is_some());
    let certs = CertSources { shared, tls: tls.as_ref(), acme: &acme };
    match_sites(d, &listen, sites_entry, &mut sites, &certs);
    listen_more::match_sites(d, &listen, sites_entry, &mut sites, &certs);
    if let Some(policy) = tls.as_ref().map(|t| &t.policy) {
        check_early_data(d, &listen, listen_pos, policy);
    }
    let peers = match get(entries, "peers") {
        Some(e) => decode_peers(d, &e.value),
        None => Vec::new(),
    };
    // What this process listens on beside the sites and `tcp`.
    let others: Vec<(Listener, Pos)> = for_logs.tcp.into_iter().chain(self::peers::opened(&peers, &stick_tables)).collect();
    let web = [listen.http.listener().is_some(), listen.https.listener().is_some()];
    check_listeners(d, listen_pos, &listen, &sites, &tcp, others.clone());
    tcp_pool::check_passes(d, &tcp, (web, &listen.more), !sites.is_empty());
    // Numbers, names and references are checked for the listeners of both kinds together.
    let only_tcp = tcp.len();
    tcp.extend(udp.iter().map(|(l, pos)| (l.base.clone(), *pos)));
    server_ids::check_names(d, &mut sites, &mut tcp, &mut listen.sockets, web, &mut listen.more);
    if forwards_entry.is_none() && udp_entry.is_none() {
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
            .chain(spoe.as_deref().unwrap_or(&[]).iter().flat_map(|e| &e.log.targets))
            .chain(log_forwards.iter().flat_map(|f| &f.targets)),
    );
    check_logger_names(
        d,
        loggers.as_deref().unwrap_or(&[]),
        log.as_ref()
            .map(|l| l.to.as_slice())
            .unwrap_or(&[])
            .iter()
            .chain(sites.iter().filter_map(|s| s.log.as_ref()).flat_map(|l| &l.to))
            .chain(tcp.iter().filter_map(|(t, _)| t.log.as_ref()).flat_map(|l| &l.to))
            .chain(spoe.as_deref().unwrap_or(&[]).iter().flat_map(|e| &e.log.to)),
    );
    if let Some(log) = &log {
        self::log::check_fields(d, log, &sites, &tcp);
    }
    let web = opened(&listen, &sites);
    let further: Vec<Listener> = listen.further(web.each_ref().map(Option::is_some)).collect();
    let mut active_listeners: Vec<&Address> = web.into_iter().flatten().chain(&further).map(|l| &l.addr).collect();
    if let Some(l) = &listen.admin {
        active_listeners.push(&l.addr);
    }
    active_listeners.extend(tcp[..only_tcp].iter().map(|(t, _)| &t.listen));
    active_listeners.extend(others.iter().map(|(l, _)| &l.addr));
    spoe::check_refs(d, spoe.as_deref().unwrap_or(&[]), &sites, &tcp, &active_listeners);
    check_uses(d, fastcgi_apps.as_deref().unwrap_or(&[]), &sites);
    attach_checks(d, fastcgi_apps.as_deref().unwrap_or(&[]), &mut sites);
    track::check_tracks(d, &sites, &tcp[..only_tcp]);
    use_route::check(d, &sites);
    stats_page::check(d, &sites, &listen);
    let mailers = match get(entries, "mailers") {
        Some(e) => decode_mailers(d, &e.value),
        None => Vec::new(),
    };
    check_peer_refs(d, &peers, &stick_tables);
    let vrrp = match get(entries, "vrrp") {
        Some(e) => vrrp::decode_vrrp(d, &e.value),
        None => Vec::new(),
    };
    let used_alerts = sites
        .iter()
        .flat_map(|s| &s.routes)
        .filter_map(|r| r.action.proxy()?.alerts.as_ref())
        .chain(tcp.iter().flat_map(|(t, _)| t.pools()).filter_map(|p| p.alerts.as_ref()));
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
    if let Some(dns) = &dns {
        check_dns_checks(d, entries, &tls, &acme, dns);
    }
    // The default addresses are for the sites without an `@`: with others only, they stay closed.
    let is_open = |l: &&Listener| l.pos.is_some() || sites.is_empty() || sites.iter().any(|s| s.listener.is_none());
    let bases = tcp.split_off(only_tcp);
    let udp = udp.into_iter().zip(bases).map(|((l, _), (base, _))| UdpListener { base, ..l }).collect();
    Some(Config {
        udp,
        acme,
        global_vars,
        http_codes,
        spoe: spoe?,
        tracing: tracing?,
        http_errors,
        listen: Listen {
            http: listen.http.listener().filter(is_open).map(|l| l.addr.clone()),
            https: listen.https.listener().filter(is_open).map(|l| l.addr.clone()),
            http3: listen.http3.map(|(l, _)| l),
            admin: listen.admin.map(|a| a.addr),
            admin_tls: listen.admin_tls,
            admin_names: listen.admin_names,
            command_sockets: listen.command_sockets.into_iter().map(|(s, _)| s).collect(),
            http_opts: listen.sockets.http,
            https_opts: listen.sockets.https,
            admin_opts: listen.sockets.admin,
            acls: listen.acls,
            tcp_request: listen.tcp_request,
            quic_initial: listen.quic_initial,
            more: listen.more.into_iter().map(|(l, _)| l).collect(),
        },
        tls,
        log,
        limits,
        trusted_proxies: trusted_proxies?,
        dns: dns?,
        resolvers: resolvers?,
        log_profiles: log_profiles?,
        loggers: loggers?,
        sites,
        tcp: tcp.into_iter().map(|(t, _)| t).collect(),
        userlists,
        run: run?,
        api: api?,
        server_state: server_state?,
        stats_file: stats_file?,
        stick_tables,
        bandwidth,
        fastcgi_apps: fastcgi_apps?,
        rings,
        log_forwards,
        mailers,
        peers,
        vrrp,
    })
}

/// `dns_check` (challenge-ready dns) looks the records up at the servers of `dns`: without any, a
/// section that asks is an error at its own line.
fn check_dns_checks(d: &mut Diags, entries: &[Entry], tls: &GlobalTls, acme: &[NamedAcme], dns: &Dns) {
    if dns.main.servers.is_some() {
        return;
    }
    let msg = "dns_check (challenge-ready dns) нужен dns с серверами: без них TXT-запись не найти";
    let tls_node = get(entries, "tls").map(|e| &e.value);
    if tls.acme_dns_check {
        let pos = tls_node.and_then(|n| match &n.kind {
            Kind::Map(list) => get(list, "acme_dns_check").map(|e| e.key_pos),
            _ => None,
        });
        d.err(pos.or(tls_node.map(|n| n.pos)).unwrap_or(Pos { line: 1, col: 1 }), format!("tls: acme_dns_check: {msg}"), None);
    }
    let acme_node = get(entries, "acme").map(|e| &e.value);
    for a in acme.iter().filter(|a| a.section.dns_check) {
        let pos = acme_node.and_then(|n| match &n.kind {
            Kind::Map(list) => get(list, &a.name).and_then(|sec| match &sec.value.kind {
                Kind::Map(keys) => get(keys, "dns_check").map(|e| e.key_pos),
                _ => None,
            }),
            _ => None,
        });
        d.err(pos.or(acme_node.map(|n| n.pos)).unwrap_or(Pos { line: 1, col: 1 }), format!("acme.{}: dns_check: {msg}", a.name), None);
    }
}

/// A name that ACME would issue in two places is an error, with both places: two `crt_store`
/// entries, or a site and an entry of another section. A site and an entry of its own section
/// may name the same host: the entry serves it. And two entries have two names, for the certificate
/// is stored, shown and served under its name.
fn check_acme_names(d: &mut Diags, sites_node: Option<&Node>, sites: &[Site], tls_node: Option<&Node>, tls: &GlobalTls) {
    struct Claim {
        name: String,
        section: String,
        pos: Pos,
        what: String,
        store: bool,
    }
    let mut claims = Vec::new();
    if let Some(Node { kind: Kind::Map(entries), .. }) = sites_node {
        // (One host on two addresses is one name, and its certificate is for both.)
        let by_key: HashMap<String, &TlsMode> = sites.iter().map(|s| (s.key().into_owned(), &s.tls)).collect();
        for e in entries {
            let (host, listener) = listen_more::split_key(&e.key);
            let host = host.to_ascii_lowercase();
            let key = listener.map_or_else(|| host.clone(), |l| format!("{host}@{l}"));
            if let Some(TlsMode::Auto { section }) = by_key.get(&key) {
                claims.push(Claim { section: section.clone(), pos: e.key_pos, what: format!("сайт {key}"), name: host, store: false });
            }
        }
    }
    if let Some(Node { kind: Kind::Map(entries), .. }) = tls_node
        && let Some(store) = get(entries, "crt_store")
        && let Kind::Seq(items) = &store.value.kind
    {
        let mut taken: HashMap<String, Pos> = HashMap::new();
        for (item, entry) in items.iter().zip(&tls.crt_store) {
            let own = entry.cert_name();
            let own = own.as_str();
            // (Two without an alias that begin with the same name are told of below.)
            if let Some(first) = taken.insert(own.to_owned(), item.pos).filter(|_| entry.alias.is_some() || !claims.iter().any(|c: &Claim| c.store && c.name == own)) {
                d.err(item.pos, format!("crt_store: имя сертификата {own} уже занято ({})", first_at(first)), Some("задайте записи свой alias".into()));
            }
            let what = format!("crt_store {own}");
            for name in entry.domains.iter().cloned().chain(entry.ips.iter().map(|ip| ip.to_string())) {
                claims.push(Claim { name, section: entry.section.clone(), pos: item.pos, what: what.clone(), store: true });
            }
        }
    }
    // (There may be tens of thousands of sites.)
    let mut by_name: HashMap<&str, Vec<&Claim>> = HashMap::new();
    for a in &claims {
        let before = by_name.entry(&a.name).or_default();
        let earlier = before.iter().find(|b| (a.store && b.store) || a.section != b.section).copied();
        before.push(a);
        if let Some(b) = earlier {
            d.err(a.pos, format!("имя {} уже выдаётся: {} ({})", a.name, b.what, first_at(b.pos)), Some("одно имя — одна секция и одна запись crt_store".into()));
        }
    }
}

/// A site's `tls: {acme: NAME}` names a section of the `acme` block; `default` is always there.
/// The error is at the site's line, as the site is written.
fn check_site_sections(d: &mut Diags, sites_node: &Node, sites: &[Site], acme: &[NamedAcme]) {
    // Not a block: decode_sites has said so already.
    let Kind::Map(entries) = &sites_node.kind else { return };
    for site in sites {
        let (TlsMode::Auto { section } | TlsMode::OnDemand { section }) = &site.tls else { continue };
        if section == self::acme::DEFAULT || acme.iter().any(|a| a.name == *section) {
            continue;
        }
        let pos = entries.iter().find(|e| e.key == site.key()).map_or(sites_node.pos, |e| e.key_pos);
        d.err(pos, format!("сайт {}: нет секции acme.{section}", site.key()), Some("объявите её в блоке acme".into()));
    }
}

/// A site with `tls: on_demand` needs `tls.on_demand`, which says who is asked.
fn check_on_demand(d: &mut Diags, sites_node: &Node, sites: &[Site], tls: Option<&GlobalTls>) {
    let (Kind::Map(entries), Some(GlobalTls { on_demand: None, .. })) = (&sites_node.kind, tls) else { return };
    for site in sites.iter().filter(|s| matches!(s.tls, TlsMode::OnDemand { .. })) {
        let pos = entries.iter().find(|e| e.key == site.key()).map_or(sites_node.pos, |e| e.key_pos);
        d.err(
            pos,
            format!("сайт {}: tls: on_demand нужен tls.on_demand с ask: без него сертификат получал бы любой, кто направит сюда своё имя", site.key()),
            Some("tls: { on_demand: { ask: \"http://127.0.0.1:5555/check\" } }".into()),
        );
    }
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
            to: Vec::new(),
            fields: Vec::new(),
        }),
    };
    let limits = match get(entries, "limits") {
        Some(e) => decode_limits(d, &e.value),
        None => Some(Limits::default()),
    };
    (tls, log, limits)
}

/// Главные слушатели, HTTP и HTTPS, если их откроют: порт по умолчанию открывают только для сайтов на
/// нём, `:443` — только для сайтов с TLS.
fn opened<'a>(listen: &'a ListenBlock, sites: &[Site]) -> [Option<&'a Listener>; 2] {
    let used = |tls: bool| sites.iter().any(|s| s.listener.is_none() && (!tls || s.tls != TlsMode::Off));
    [listen.http.listener().filter(|l| l.pos.is_some() || used(false)), listen.https.listener().filter(|l| l.pos.is_some() || used(true))]
}

/// Конфликты портов слушателей: http, https, admin, их дальнейшие адреса, `more`, затем tcp в порядке
/// объявления, затем `others`. Порты сайтов по умолчанию считаются, только если их откроют (см. [`opened`]).
fn check_listeners(d: &mut Diags, listen_pos: Pos, listen: &ListenBlock, sites: &[Site], tcp: &[(TcpListener, Pos)], others: Vec<(Listener, Pos)>) {
    let web = opened(listen, sites);
    let further = listen.further(web.each_ref().map(Option::is_some));
    let mut listeners: Vec<(Listener, Pos)> = web.into_iter().flatten().chain(&listen.admin).cloned().chain(further).map(|l| (l, listen_pos)).collect();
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
    listeners.extend(others);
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
            d.err(root.pos, format!("сайт \"{}\": секция http_errors \"{name}\" не объявлена", site.key()), None);
        }
    }
}
