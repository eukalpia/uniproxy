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
mod errors_pages;
mod global;
mod health;
mod listen;
mod log;
mod options;
mod proxy;
mod route;
mod rules;
mod site;
mod stick;
mod tcp;
mod timeouts;
mod tls;
mod userlists;
mod util;
mod listen_opts;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};

use self::errors_pages::decode_http_errors;
use self::global::{decode_api, decode_limits, decode_run, decode_trusted_proxies};
use self::listen::{Listener, check_listener_conflicts, decode_listen, default_http, default_https};
use self::listen_opts::ListenSockets;
use self::log::{DEFAULT_LOG_TAG, decode_log};
use self::site::decode_sites;
use self::stick::decode_stick_tables;
use self::tcp::decode_tcp_list;
use self::tls::decode_global_tls;
use self::userlists::decode_userlists;
use self::util::{fields, get};

const ROOT_KEYS: &[&str] =
    &["listen", "tls", "log", "limits", "sites", "tcp", "userlists", "run", "api", "stick_tables", "http_errors", "trusted_proxies"];

/// Разбирает корень. Возвращает `None` только при ошибках (они уже записаны).
pub(crate) fn decode(root: &Node, d: &mut Diags) -> Option<Config> {
    let entries = fields(d, root, ROOT_KEYS)?;

    let (listen_pos, http, https, admin, sockets) = decode_listen_block(d, root, entries);
    let (tls, log, limits) = decode_global_blocks(d, entries);

    let trusted_proxies = match get(entries, "trusted_proxies") {
        Some(e) => decode_trusted_proxies(d, &e.value),
        None => Some(Vec::new()),
    };
    let sites_entry = get(entries, "sites");
    let sites = match sites_entry {
        Some(e) => decode_sites(d, &e.value),
        None => Vec::new(),
    };
    let stick_tables = match get(entries, "stick_tables") {
        Some(e) => decode_stick_tables(d, &e.value),
        None => Vec::new(),
    };
    let api = match get(entries, "api") {
        Some(e) => decode_api(d, &e.value),
        None => Some(ApiConfig::default()),
    };
    let run = match get(entries, "run") {
        Some(e) => decode_run(d, &e.value),
        None => Some(RunAs::default()),
    };
    let userlists = match get(entries, "userlists") {
        Some(e) => decode_userlists(d, &e.value),
        None => Vec::new(),
    };
    let tcp_entry = get(entries, "tcp");
    let tcp = match tcp_entry {
        Some(e) => decode_tcp_list(d, &e.value),
        None => Vec::new(),
    };

    check_listeners(d, listen_pos, &http, &https, &admin, &tcp);
    check_not_empty(d, root, sites_entry, tcp_entry);

    let http_errors = match get(entries, "http_errors") {
        Some(e) => decode_http_errors(d, &e.value),
        None => Vec::new(),
    };
    check_errorfiles(d, root, &sites, &http_errors);
    let (tls, log, limits) = (tls?, log?, limits?);
    let (http, https) = (http?, https?);
    Some(Config {
        http_errors,
        listen: Listen {
            http: http.addr,
            https: https.addr,
            admin: admin.map(|a| a.addr),
            http_opts: sockets.http,
            https_opts: sockets.https,
            admin_opts: sockets.admin,
        },
        tls,
        log,
        limits,
        trusted_proxies: trusted_proxies?,
        sites,
        tcp: tcp.into_iter().map(|(t, _)| t).collect(),
        userlists,
        run: run?,
        api: api?,
        stick_tables,
    })
}

/// Блок `listen` и позиция, с которой проверяются порты. Без блока — адреса по умолчанию.
fn decode_listen_block(
    d: &mut Diags,
    root: &Node,
    entries: &[Entry],
) -> (Pos, Option<Listener>, Option<Listener>, Option<Listener>, ListenSockets) {
    let listen_pos = get(entries, "listen").map_or(root.pos, |e| e.value.pos);
    let (http, https, admin, sockets) = match get(entries, "listen") {
        Some(e) => decode_listen(d, &e.value),
        None => (Some(default_http()), Some(default_https()), None, ListenSockets::default()),
    };
    (listen_pos, http, https, admin, sockets)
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
            tag: DEFAULT_LOG_TAG.to_string(),
            targets: Vec::new(),
        }),
    };
    let limits = match get(entries, "limits") {
        Some(e) => decode_limits(d, &e.value),
        None => Some(Limits {
            max_header: ByteSize(16 * 1024),
            max_body: None,
            max_connections: 100_000,
            max_compressions: 256,
        }),
    };
    (tls, log, limits)
}

/// Конфликты портов слушателей: http, https, admin, затем tcp в порядке объявления.
fn check_listeners(
    d: &mut Diags,
    listen_pos: Pos,
    http: &Option<Listener>,
    https: &Option<Listener>,
    admin: &Option<Listener>,
    tcp: &[(TcpListener, Pos)],
) {
    // Порядок проверки: http, https, затем tcp в порядке объявления.
    let mut listeners: Vec<(Listener, Pos)> = Vec::new();
    if let Some(h) = http {
        listeners.push((h.clone(), listen_pos));
    }
    if let Some(s) = https {
        listeners.push((s.clone(), listen_pos));
    }
    if let Some(a) = admin {
        listeners.push((a.clone(), listen_pos));
    }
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
