//! Схема и семантика: дерево узлов → `model::Config`.
//!
//! Правила:
//! - неизвестный ключ — ошибка с подсказкой (расстояние Левенштейна ≤ 2);
//! - каждый дочерний узел разбирается до того, как родитель решит, что делать дальше,
//!   поэтому все независимые ошибки собираются, а не только первая;
//! - значения, которые не удалось разобрать, пропускаются: результат всё равно
//!   отбрасывается, потому что ошибки есть.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use uniproxy_syslog::{Destination, LogDirective};

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

mod listen_opts;
use listen_opts::{ListenSockets, Role, decode_listener, decode_server};

const ROOT_KEYS: &[&str] =
    &["listen", "tls", "log", "limits", "sites", "tcp", "userlists", "run", "api", "stick_tables", "http_errors"];
const STICK_KEYS: &[&str] = &["type", "len", "size", "expire", "store"];
const API_KEYS: &[&str] = &["token"];
const RUN_KEYS: &[&str] = &["user", "group", "chroot", "pidfile", "hard_stop_after", "cpu_map"];
const USER_KEYS: &[&str] = &["password", "insecure_password", "groups"];
const LISTEN_KEYS: &[&str] = &["http", "https", "admin"];
const TLS_GLOBAL_KEYS: &[&str] = &["acme_email", "acme_ca", "storage", "min_version"];
const LOG_KEYS: &[&str] = &["access", "format", "tag", "targets"];
const LIMITS_KEYS: &[&str] = &["max_header", "max_body", "max_connections", "max_compressions"];
const COMPRESS_KEYS: &[&str] = &["algorithms", "types", "min_size", "level"];
const CACHE_KEYS: &[&str] = &["size", "max_object", "max_age", "vary"];
const SITE_KEYS: &[&str] = &[
    "to", "balance", "health", "timeouts", "backend_tls", "routes", "tls", "rate_limit", "http", "response_headers", "acls", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "allbackups", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay",
    "http_request", "http_response", "http_after_response", "compress", "cache", "client_auth", "errorfiles", "errors",
    "unique_id", "captures", "options",
];
const CLIENT_AUTH_KEYS: &[&str] = &["ca", "verify"];
const ROUTE_KEYS: &[&str] = &[
    "path", "methods", "header", "query", "to", "redirect", "balance", "health", "timeouts", "backend_tls", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "allbackups", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay",
    "headers", "response_headers", "http_request", "http_response", "http_after_response",
];
const HEADER_RULE_KEYS: &[&str] = &["set", "remove"];
const REDIRECT_KEYS: &[&str] = &["to", "code"];
const BACKEND_KEYS: &[&str] = &["addr", "weight", "backup", "max_connections", "tls", "slowstart", "cookie", "name", "minconn"];
const COOKIE_KEYS: &[&str] = &[
    "name", "mode", "preserve", "indirect", "nocache", "httponly", "secure", "domain", "maxidle", "maxlife", "dynamic", "dynamic_cookie_key",
];
const BACKEND_TLS_KEYS: &[&str] = &["verify", "ca", "sni"];
const HTTP_HEALTH_KEYS: &[&str] = &[
    "path",
    "every",
    "timeout",
    "rise",
    "fall",
    "fastinter",
    "downinter",
    "init_state",
    "log_checks",
    "type",
    "expect",
    "disable_on_404",
    "tcp",
    "agent",
    "method",
    "host",
    "headers",
    "sni",
    "observe",
    "error_limit",
    "on_error",
];
const TCP_HEALTH_KEYS: &[&str] = &[
    "every",
    "timeout",
    "rise",
    "fall",
    "fastinter",
    "downinter",
    "init_state",
    "log_checks",
    "type",
    "tcp",
    "agent",
    "sni",
    "observe",
    "error_limit",
    "on_error",
];
const HTTP_TIMEOUT_KEYS: &[&str] = &["connect", "request", "idle", "queue", "tarpit"];
const TCP_TIMEOUT_KEYS: &[&str] = &["connect", "idle", "queue"];
const TCP_KEYS: &[&str] = &[
    "listen",
    "to",
    "balance",
    "health",
    "timeouts",
    "backend_tls",
    "acls",
    "tcp_request",
    "accept_proxy",
    "send_proxy",
    "max_connections",
    "retries",
    "server_keepalive",
    "server_nolinger",
    "source",
    "server_tfo",
];
const MANUAL_TLS_KEYS: &[&str] = &["cert", "key"];

const NULL_MSG: &str = "значение не может быть пустым";
const NULL_HINT: &str = "удалите ключ или укажите значение";
const NO_QUOTES_MSG: &str = "значение должно быть без кавычек";
const BLOCK_MSG: &str = "ожидался блок вида ключ: значение";
const LIST_MSG: &str = "ожидался список";
const BOOL_MSG: &str = "ожидалось true или false";
const BOOL_HINT: &str = "в YAML 1.2 yes, no, on и off — это строки; используйте true или false";
const WILDCARD_HINT: &str = "например \"*.example.com\"";
const HOST_HINT: &str = "допустимы буквы, цифры, дефис и точки; шаблон: \"*.example.com\"";

// ---------------------------------------------------------------------------
// Общие помощники
// ---------------------------------------------------------------------------

/// Расстояние Левенштейна между двумя ключами.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            cur[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Узел-блок: пары ключ-значение. Ошибки типа сообщаются здесь.
fn block<'n>(d: &mut Diags, node: &'n Node) -> Option<&'n [Entry]> {
    match &node.kind {
        Kind::Map(entries) => Some(entries),
        Kind::Invalid => None,
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Scalar { .. } | Kind::Seq(_) => {
            d.err(node.pos, BLOCK_MSG, None);
            None
        }
    }
}

/// Блок с проверкой ключей: неизвестные ключи дают ошибку с подсказкой.
fn fields<'n>(d: &mut Diags, node: &'n Node, allowed: &[&str]) -> Option<&'n [Entry]> {
    let entries = block(d, node)?;
    for entry in entries {
        if !allowed.contains(&entry.key.as_str()) {
            unknown_key(d, entry, allowed);
        }
    }
    Some(entries)
}

fn unknown_key(d: &mut Diags, entry: &Entry, allowed: &[&str]) {
    let best = allowed
        .iter()
        .map(|a| (edit_distance(&entry.key, a), *a))
        .min_by_key(|(dist, _)| *dist);
    let hint = match best {
        Some((dist, name)) if dist <= 2 => format!("может быть, \"{name}\"?"),
        _ => format!("допустимые ключи: {}", allowed.join(", ")),
    };
    d.err(
        entry.key_pos,
        format!("неизвестный ключ \"{}\"", entry.key),
        Some(hint),
    );
}

fn get<'n>(entries: &'n [Entry], key: &str) -> Option<&'n Entry> {
    entries.iter().find(|e| e.key == key)
}

/// Обязательный ключ. Ошибка ставится на блок-родитель.
fn required<'n>(d: &mut Diags, entries: &'n [Entry], parent: Pos, key: &str) -> Option<&'n Node> {
    match get(entries, key) {
        Some(e) => Some(&e.value),
        None => {
            d.err(
                parent,
                format!("обязательный ключ \"{key}\" отсутствует"),
                None,
            );
            None
        }
    }
}

fn null_error(d: &mut Diags, node: &Node) {
    d.err(node.pos, NULL_MSG, Some(NULL_HINT.into()));
}

/// Скаляр любого стиля. `msg` — текст ошибки для блока или списка.
fn scalar<'n>(d: &mut Diags, node: &'n Node, msg: &str) -> Option<(&'n str, bool)> {
    match &node.kind {
        Kind::Scalar { text, quoted } => Some((text.as_str(), *quoted)),
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Seq(_) | Kind::Map(_) => {
            d.err(node.pos, msg, None);
            None
        }
    }
}

/// Строка любого стиля.
fn text<'n>(d: &mut Diags, node: &'n Node) -> Option<&'n str> {
    scalar(d, node, "ожидалась строка").map(|(t, _)| t)
}

/// Значение, которое должно быть без кавычек: `true`, числа.
fn plain<'n>(d: &mut Diags, node: &'n Node, msg: &str) -> Option<&'n str> {
    let (t, quoted) = scalar(d, node, msg)?;
    if quoted {
        d.err(node.pos, NO_QUOTES_MSG, None);
        return None;
    }
    Some(t)
}

/// Строка, которую разбирает функция из модуля `value` (или своя).
fn typed<T>(
    d: &mut Diags,
    node: &Node,
    parse: impl Fn(&str) -> Result<T, ValueError>,
) -> Option<T> {
    let t = text(d, node)?;
    report(d, node.pos, parse(t))
}

/// Значение без кавычек, которое разбирает функция.
fn plain_typed<T>(
    d: &mut Diags,
    node: &Node,
    msg: &str,
    parse: impl Fn(&str) -> Result<T, ValueError>,
) -> Option<T> {
    let t = plain(d, node, msg)?;
    report(d, node.pos, parse(t))
}

fn report<T>(d: &mut Diags, pos: Pos, r: Result<T, ValueError>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            d.err(pos, e.message, e.hint);
            None
        }
    }
}

fn bool_value(d: &mut Diags, node: &Node) -> Option<bool> {
    let t = plain(d, node, BOOL_MSG)?;
    match t {
        "true" => Some(true),
        "false" => Some(false),
        "yes" | "Yes" | "YES" | "no" | "No" | "NO" | "on" | "On" | "ON" | "off" | "Off" | "OFF"
        | "y" | "Y" | "n" | "N" => {
            d.err(node.pos, BOOL_MSG, Some(BOOL_HINT.into()));
            None
        }
        _ => {
            d.err(node.pos, BOOL_MSG, None);
            None
        }
    }
}

/// Целое число без знака, без ведущих нулей.
fn parse_count(s: &str) -> Result<u64, ValueError> {
    let not_int = || ValueError {
        message: "ожидалось целое число".into(),
        hint: None,
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(not_int());
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(ValueError {
            message: format!("ведущие нули недопустимы: \"{s}\""),
            hint: Some(format!("напишите {}", s.trim_start_matches('0'))),
        });
    }
    s.parse::<u64>().map_err(|_| ValueError {
        message: format!("число слишком большое: \"{s}\""),
        hint: None,
    })
}

fn validate_email(s: &str) -> Result<String, ValueError> {
    let ok = match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !s.chars().any(char::is_whitespace)
        }
        None => false,
    };
    if ok {
        Ok(s.to_string())
    } else {
        Err(ValueError {
            message: format!("неверный email \"{s}\""),
            hint: None,
        })
    }
}

fn path_text(d: &mut Diags, node: &Node) -> Option<PathBuf> {
    let t = text(d, node)?;
    if t.is_empty() || t.contains('\0') {
        d.err(node.pos, "путь не может быть пустым", None);
        return None;
    }
    Some(PathBuf::from(t))
}

fn is_wildcard(addr: &Address) -> bool {
    match addr {
        Address::Any { .. } => true,
        Address::Ip(sa) => sa.ip().is_unspecified(),
        _ => false,
    }
}

fn port_of(addr: &Address) -> Option<u16> {
    match addr {
        Address::Any { port } | Address::Name { port, .. } => Some(*port),
        Address::Ip(sa) => Some(sa.port()),
        Address::Unix(_) => None,
    }
}

/// Два listener-а конфликтуют, если порты совпадают, а адреса пересекаются:
/// один из них — подстановочный или адреса равны.
fn listeners_conflict(a: &Address, b: &Address) -> bool {
    match (port_of(a), port_of(b)) {
        (Some(pa), Some(pb)) if pa == pb => is_wildcard(a) || is_wildcard(b) || a == b,
        _ => false,
    }
}

fn default_http_health() -> HealthCheck {
    HealthCheck::default()
}

fn default_tcp_health() -> HealthCheck {
    HealthCheck::tcp()
}

fn default_timeouts() -> Timeouts {
    Timeouts::default()
}

fn default_tcp_timeouts() -> TcpTimeouts {
    TcpTimeouts {
        connect: Duration::from_secs(5),
        idle: Duration::from_secs(60),
        queue: Duration::from_secs(5),
    }
}

// ---------------------------------------------------------------------------
// Верхний уровень
// ---------------------------------------------------------------------------

/// Слушатель для проверки конфликтов портов.
#[derive(Clone)]
struct Listener {
    addr: Address,
    /// `None` значит значение по умолчанию.
    pos: Option<Pos>,
    /// Для значений по умолчанию: имя ключа, например `listen.http`.
    default_label: Option<&'static str>,
}

impl Listener {
    fn origin(&self) -> String {
        match (self.pos, self.default_label) {
            (Some(p), _) => first_at(p),
            (None, Some(label)) => format!("первое объявление: {label}, значение по умолчанию"),
            (None, None) => String::new(),
        }
    }
}

/// Разбирает корень. Возвращает `None` только при ошибках (они уже записаны).
pub(crate) fn decode(root: &Node, d: &mut Diags) -> Option<Config> {
    let entries = fields(d, root, ROOT_KEYS)?;

    let listen_pos = get(entries, "listen").map_or(root.pos, |e| e.value.pos);
    let (http, https, admin, sockets) = match get(entries, "listen") {
        Some(e) => decode_listen(d, &e.value),
        None => (Some(default_http()), Some(default_https()), None, ListenSockets::default()),
    };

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

    // Порядок проверки: http, https, затем tcp в порядке объявления.
    let mut listeners: Vec<(Listener, Pos)> = Vec::new();
    if let Some(h) = &http {
        listeners.push((h.clone(), listen_pos));
    }
    if let Some(s) = &https {
        listeners.push((s.clone(), listen_pos));
    }
    if let Some(a) = &admin {
        listeners.push((a.clone(), listen_pos));
    }
    for (t, pos) in &tcp {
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

    let http_errors = match get(entries, "http_errors") {
        Some(e) => decode_http_errors(d, &e.value),
        None => Vec::new(),
    };
    for site in sites.iter() {
        if let Some(name) = &site.errorfiles
            && !http_errors.iter().any(|s| &s.name == name)
        {
            d.err(root.pos, format!("сайт \"{}\": секция http_errors \"{name}\" не объявлена", site.host), None);
        }
    }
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
        sites,
        tcp: tcp.into_iter().map(|(t, _)| t).collect(),
        userlists,
        run: run?,
        api: api?,
        stick_tables,
    })
}

/// `stick_tables: { <имя>: { type, len, size, expire, store } }`. Значения проверяются при
/// сборке сервиса (там известны типы данных).
fn decode_stick_tables(d: &mut Diags, node: &Node) -> Vec<StickTableDef> {
    let Some(tables) = block(d, node) else { return Vec::new() };
    let mut out = Vec::new();
    for t in tables {
        if !valid_ident(&t.key) {
            d.err(t.key_pos, format!("неверное имя таблицы \"{}\"", t.key), None);
            continue;
        }
        let Some(f) = fields(d, &t.value, STICK_KEYS) else { continue };
        let key_type = required(d, f, t.value.pos, "type").and_then(|n| text(d, n)).map(str::to_string);
        let len = match get(f, "len") {
            Some(e) => plain_typed(d, &e.value, "ожидалось целое число", parse_count).map(|v| Some(v as u32)),
            None => Some(None),
        };
        let size = required(d, f, t.value.pos, "size").and_then(|n| text(d, n)).and_then(|s| {
            let (digits, mult) = match s.strip_suffix('k') {
                Some(x) => (x, 1_000),
                None => match s.strip_suffix('m') {
                    Some(x) => (x, 1_000_000),
                    None => (s, 1),
                },
            };
            match digits.parse::<u64>() {
                Ok(n) if n > 0 && n.checked_mul(mult).is_some_and(|v| v <= 100_000_000) => Some(n * mult),
                _ => {
                    d.err(t.value.pos, format!("size: ожидалось число записей от 1 до 100m, получено \"{s}\""), None);
                    None
                }
            }
        });
        let expire = match get(f, "expire") {
            Some(e) => typed(d, &e.value, value::parse_duration),
            None => Some(Duration::from_secs(60)),
        };
        let store = match get(f, "store") {
            Some(e) => string_list(d, &e.value, "store").map(|v| v.into_iter().map(|(s, _)| s).collect()),
            None => Some(Vec::new()),
        };
        let (Some(key_type), Some(len), Some(size), Some(expire), Some(store)) = (key_type, len, size, expire, store) else { continue };
        out.push(StickTableDef { name: t.key.clone(), key_type, len, size, expire, store, file: d.file().to_string(), line: t.key_pos.line });
    }
    out
}

/// `api: { token: "<секрет>" | "env:ИМЯ" }`.
fn decode_api(d: &mut Diags, node: &Node) -> Option<ApiConfig> {
    let entries = fields(d, node, API_KEYS)?;
    let Some(e) = get(entries, "token") else { return Some(ApiConfig::default()) };
    let raw = text(d, &e.value)?;
    let token = match raw.strip_prefix("env:") {
        Some(var) => match std::env::var(var) {
            Ok(v) => v,
            Err(_) => {
                d.err(e.value.pos, format!("переменная окружения {var} не задана"), None);
                return None;
            }
        },
        None => raw.to_string(),
    };
    if token.len() < 24 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        d.err(e.value.pos, "токен API: не короче 24 печатных символов без пробелов", Some("например: openssl rand -hex 24".into()));
        return None;
    }
    Some(ApiConfig { token: Some(token) })
}

/// `run: { user, group, chroot }`.
fn decode_run(d: &mut Diags, node: &Node) -> Option<RunAs> {
    let entries = fields(d, node, RUN_KEYS)?;
    let mut r = RunAs::default();
    let mut ok = true;
    for (key, slot) in [("user", &mut r.user), ("group", &mut r.group)] {
        if let Some(e) = get(entries, key) {
            match text(d, &e.value) {
                Some(v) if !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) => {
                    *slot = Some(v.to_string());
                }
                Some(v) => {
                    d.err(e.value.pos, format!("неверное имя: \"{v}\""), None);
                    ok = false;
                }
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "chroot") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') => r.chroot = Some(PathBuf::from(p)),
            Some(p) => {
                d.err(e.value.pos, format!("chroot должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "pidfile") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') => r.pidfile = Some(PathBuf::from(p)),
            Some(p) => {
                d.err(e.value.pos, format!("pidfile должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "hard_stop_after") {
        match typed(d, &e.value, value::parse_duration) {
            Some(t) => r.hard_stop_after = t,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "cpu_map") {
        match typed(d, &e.value, value::parse_cpu_map) {
            Some(m) => r.cpu_map = m,
            None => ok = false,
        }
    }
    ok.then_some(r)
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `userlists: { <список>: { <пользователь>: "<хеш>" | {password|insecure_password, groups} } }`.
fn decode_userlists(d: &mut Diags, node: &Node) -> Vec<UserlistDef> {
    let Some(lists) = block(d, node) else { return Vec::new() };
    let mut out = Vec::new();
    for l in lists {
        if !valid_ident(&l.key) {
            d.err(l.key_pos, format!("неверное имя списка \"{}\"", l.key), Some("буквы, цифры, _ - . (до 64)".into()));
            continue;
        }
        let Some(users) = block(d, &l.value) else { continue };
        if users.is_empty() {
            d.err(l.key_pos, format!("список \"{}\" пуст", l.key), None);
            continue;
        }
        let mut defs = Vec::new();
        for u in users {
            if !valid_ident(&u.key) {
                d.err(u.key_pos, format!("неверное имя пользователя \"{}\"", u.key), Some("буквы, цифры, _ - . (до 64)".into()));
                continue;
            }
            let (password, groups) = match &u.value.kind {
                Kind::Scalar { .. } => match text(d, &u.value) {
                    Some(h) => (UserPassword::Hash(h.to_string()), Vec::new()),
                    None => continue,
                },
                Kind::Map(_) => {
                    let Some(f) = fields(d, &u.value, USER_KEYS) else { continue };
                    let pw = match (get(f, "password"), get(f, "insecure_password")) {
                        (Some(p), None) => text(d, &p.value).map(|h| UserPassword::Hash(h.to_string())),
                        (None, Some(p)) => text(d, &p.value).map(|h| UserPassword::Insecure(h.to_string())),
                        (Some(_), Some(_)) => {
                            d.err(u.key_pos, "password и insecure_password нельзя использовать вместе", None);
                            None
                        }
                        (None, None) => {
                            d.err(u.key_pos, "нужен password (хеш) или insecure_password", None);
                            None
                        }
                    };
                    let groups = match get(f, "groups") {
                        Some(g) => string_list(d, &g.value, "groups").map(|v| v.into_iter().map(|(s, _)| s).collect::<Vec<_>>()),
                        None => Some(Vec::new()),
                    };
                    let (Some(pw), Some(groups)) = (pw, groups) else { continue };
                    if let Some(bad) = groups.iter().find(|g| !valid_ident(g)) {
                        d.err(u.key_pos, format!("неверное имя группы \"{bad}\""), None);
                        continue;
                    }
                    (pw, groups)
                }
                _ => {
                    d.err(u.value.pos, "ожидался хеш пароля или блок {password, groups}", None);
                    continue;
                }
            };
            defs.push(UserDef { name: u.key.clone(), password, groups, file: d.file().to_string(), line: u.key_pos.line });
        }
        out.push(UserlistDef { name: l.key.clone(), users: defs });
    }
    out
}

fn default_http() -> Listener {
    Listener {
        addr: Address::Any { port: 80 },
        pos: None,
        default_label: Some("listen.http"),
    }
}

fn default_https() -> Listener {
    Listener {
        addr: Address::Any { port: 443 },
        pos: None,
        default_label: Some("listen.https"),
    }
}

fn check_listener_conflicts(listeners: &[(Listener, Pos)], d: &mut Diags) {
    for i in 0..listeners.len() {
        for j in 0..i {
            let (earlier, _) = &listeners[j];
            let (later, fallback) = &listeners[i];
            if listeners_conflict(&earlier.addr, &later.addr) {
                let port = port_of(&later.addr).unwrap_or(0);
                let pos = later.pos.unwrap_or(*fallback);
                d.err(
                    pos,
                    format!("порт {port} уже занят"),
                    Some(earlier.origin()),
                );
                break;
            }
        }
    }
}

/// Адреса `listen.http`, `listen.https` и `listen.admin`. Каждый может не разобраться
/// (`None`); `admin` ещё и `None`, если не задан (эндпоинт выключен).
fn decode_listen(
    d: &mut Diags,
    node: &Node,
) -> (Option<Listener>, Option<Listener>, Option<Listener>, ListenSockets) {
    let Some(entries) = fields(d, node, LISTEN_KEYS) else {
        return (None, None, None, ListenSockets::default());
    };
    let mut sockets = ListenSockets::default();
    let mut one = |d: &mut Diags, e: &Entry, role: Role| -> Option<Listener> {
        let (addr, opts) = decode_listener(d, &e.value, role)?;
        match (role, e.key.as_str()) {
            (Role::Web, "https") => sockets.https = opts,
            (Role::Web, _) => sockets.http = opts,
            _ => sockets.admin = opts,
        }
        Some(Listener { addr, pos: Some(e.value.pos), default_label: None })
    };
    let admin = get(entries, "admin").and_then(|e| one(d, e, Role::Admin));
    let http = match get(entries, "http") {
        Some(e) => one(d, e, Role::Web),
        None => Some(default_http()),
    };
    let https = match get(entries, "https") {
        Some(e) => one(d, e, Role::Web),
        None => Some(default_https()),
    };
    (http, https, admin, sockets)
}

fn decode_listen_addr(d: &mut Diags, node: &Node) -> Option<Address> {
    let addr = typed(d, node, value::parse_address)?;
    if let Address::Name { .. } = addr {
        d.err(node.pos, "адрес listen должен быть :порт или IP:порт", None);
        return None;
    }
    Some(addr)
}

fn decode_global_tls(d: &mut Diags, node: &Node) -> Option<GlobalTls> {
    let entries = fields(d, node, TLS_GLOBAL_KEYS)?;
    let acme_email = match get(entries, "acme_email") {
        Some(e) => Some(typed(d, &e.value, validate_email)?),
        None => None,
    };
    let acme_ca = match get(entries, "acme_ca") {
        Some(e) => Some(typed(d, &e.value, value::parse_acme_ca)?),
        None => None,
    };
    let storage = match get(entries, "storage") {
        Some(e) => Some(typed(d, &e.value, value::parse_dir)?),
        None => None,
    };
    let min_version = match get(entries, "min_version") {
        Some(e) => typed(d, &e.value, value::parse_min_tls_version)?,
        None => MinTlsVersion::default(),
    };
    Some(GlobalTls { acme_email, acme_ca, storage, min_version })
}

fn decode_log(d: &mut Diags, node: &Node) -> Option<LogConfig> {
    let entries = fields(d, node, LOG_KEYS)?;
    let access = match get(entries, "access") {
        Some(e) => {
            let t = text(d, &e.value);
            match t {
                Some("stdout") => Some(AccessLog::Stdout),
                Some("stderr") => Some(AccessLog::Stderr),
                Some("off") => Some(AccessLog::Off),
                Some("") | None => {
                    if t.is_some() {
                        d.err(e.value.pos, "путь не может быть пустым", None);
                    }
                    None
                }
                Some(path) => Some(AccessLog::File(PathBuf::from(path))),
            }
        }
        None => Some(AccessLog::Stdout),
    };
    let format = match get(entries, "format") {
        Some(e) => match text(d, &e.value) {
            Some("default") => Some(LogFormat::Default),
            Some("json") => Some(LogFormat::Json),
            Some("httplog") => Some(LogFormat::Haproxy("httplog".into())),
            Some("clf") => Some(LogFormat::Haproxy("clf".into())),
            Some("httpslog") => Some(LogFormat::Haproxy("httpslog".into())),
            Some(custom) if custom.contains('%') => Some(LogFormat::Haproxy(custom.to_string())),
            Some(other) => {
                d.err(
                    e.value.pos,
                    format!("недопустимое значение \"{other}\""),
                    Some("допустимо: default, json, httplog, httpslog, clf или строка log-format HAProxy с %-псевдонимами".into()),
                );
                None
            }
            None => None,
        },
        None => Some(LogFormat::Default),
    };
    let tag = match get(entries, "tag") {
        Some(e) => decode_log_tag(d, &e.value),
        None => Some(DEFAULT_LOG_TAG.to_string()),
    };
    let targets = match get(entries, "targets") {
        Some(e) => decode_log_targets(d, &e.value),
        None => Some(Vec::new()),
    };
    Some(LogConfig {
        access: access?,
        format: format?,
        tag: tag?,
        targets: targets?,
    })
}

/// Syslog tag used when `log.tag` is not set.
const DEFAULT_LOG_TAG: &str = "uniproxy";
const LOG_TAG_MAX: usize = 32;

fn decode_log_tag(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    let ok = !t.is_empty()
        && t.len() <= LOG_TAG_MAX
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !ok {
        d.err(
            node.pos,
            format!("недопустимый тег журнала \"{t}\""),
            Some(format!(
                "допустимы буквы, цифры, _ . - (до {LOG_TAG_MAX} знаков)"
            )),
        );
        return None;
    }
    Some(t.to_string())
}

const LOG_TARGET_HINT: &str =
    "как директива log в HAProxy без слова log, например \"udp@10.0.0.5:514 local0 info\"";

/// `log.targets`: each item is checked with the syslog crate's own parser, so every error the
/// directive can produce is reported here with the file, line and column of the item.
fn decode_log_targets(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items = decode_rule_list(d, node)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let pos = Pos {
            line: item.line,
            col: item.col,
        };
        match LogDirective::parse(&item.text) {
            Ok(dir) if matches!(dir.destination, Destination::Ring(_)) => d.err(
                pos,
                "цель ring@ недоступна для журнала доступа",
                Some("допустимы udp@, tcp@, unix:, /путь, stdout, stderr".into()),
            ),
            Ok(_) => out.push(item),
            Err(e) => d.err(
                pos,
                format!("неверная директива log: {e}"),
                Some(LOG_TARGET_HINT.into()),
            ),
        }
    }
    Some(out)
}

fn decode_limits(d: &mut Diags, node: &Node) -> Option<Limits> {
    let entries = fields(d, node, LIMITS_KEYS)?;
    let max_header = match get(entries, "max_header") {
        Some(e) => typed(d, &e.value, value::parse_size),
        None => Some(ByteSize(16 * 1024)),
    };
    let max_body = match get(entries, "max_body") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(100_000),
    };
    let max_compressions = match get(entries, "max_compressions") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(256),
    };
    Some(Limits {
        max_compressions: max_compressions?,
        max_connections: max_connections?,
        max_header: max_header?,
        max_body: max_body?,
    })
}

// ---------------------------------------------------------------------------
// Сайты и маршруты
// ---------------------------------------------------------------------------

/// Приводит имя хоста к нижнему регистру и проверяет шаблон.
fn normalize_host(raw: &str) -> Result<String, ValueError> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains('*') {
        let rest = lower.strip_prefix("*.").unwrap_or("");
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

fn decode_sites(d: &mut Diags, node: &Node) -> Vec<Site> {
    let Some(entries) = block(d, node) else {
        return Vec::new();
    };
    let mut seen: HashMap<String, Pos> = HashMap::new();
    let mut sites = Vec::new();
    for entry in entries {
        let host = match normalize_host(&entry.key) {
            Ok(h) => h,
            Err(e) => {
                d.err(entry.key_pos, e.message, e.hint);
                continue;
            }
        };
        if let Some(first) = seen.get(&host) {
            d.err(
                entry.key_pos,
                format!("сайт \"{host}\" уже объявлен"),
                Some(first_at(*first)),
            );
            continue;
        }
        seen.insert(host.clone(), entry.key_pos);
        if let Some(site) = decode_site(d, host, entry.key_pos, &entry.value) {
            sites.push(site);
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

fn decode_site(d: &mut Diags, host: String, key_pos: Pos, node: &Node) -> Option<Site> {
    let entries = fields(d, node, SITE_KEYS)?;
    let to = get(entries, "to");
    let routes_entry = get(entries, "routes");
    match (to, routes_entry) {
        (Some(_), Some(_)) => {
            d.err(key_pos, "to и routes нельзя использовать вместе", None);
        }
        (None, None) => {
            d.err(key_pos, "сайт должен содержать to или routes", None);
        }
        _ => {}
    }
    if routes_entry.is_some() {
        for key in ["balance", "health", "backend_tls", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "allbackups", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay"] {
            if let Some(e) = get(entries, key) {
                d.err(e.key_pos, format!("ключ \"{key}\" задаётся в маршруте, когда у сайта есть routes"), None);
            }
        }
    }

    let tls = match get(entries, "tls") {
        Some(e) => decode_tls(d, &e.value),
        None => Some(TlsMode::Auto),
    };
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
    let site_resp = match get(entries, "http_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let site_after = match get(entries, "http_after_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let routes = match (to, routes_entry) {
        // Shorthand: `to` (with `balance`, `health`, `timeouts`) is one route for every path.
        (Some(t), None) => decode_proxy(d, entries, t).map(|action| {
            vec![Route {
                matcher: Matcher {
                    path: PathMatch::Prefix(String::new()),
                    methods: Vec::new(),
                    headers: Vec::new(),
                    query: Vec::new(),
                },
                action,
                headers: HeaderRules::default(),
                response_headers: HeaderRules::default(),
                http_request: Vec::new(),
                http_response: Vec::new(),
                http_after_response: Vec::new(),
            }]
        }),
        (None, Some(r)) => decode_routes(d, &r.value),
        _ => None,
    };
    let compress = match get(entries, "compress") {
        Some(e) => decode_compress(d, &e.value),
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
    let errorfiles = match get(entries, "errorfiles") {
        Some(e) => match text(d, &e.value) {
            Some(t) if valid_ident(t) => Some(Some(t.to_string())),
            Some(t) => {
                d.err(e.value.pos, format!("неверное имя секции \"{t}\""), None);
                None
            }
            None => None,
        },
        None => Some(None),
    };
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
    // `timeouts.tarpit` of the site's own rules. Shorthand (`to`): the one route's value, which
    // the route's rules use too. With `routes`: the site's `timeouts` block (tarpit only).
    let site_tarpit = match (to, routes_entry) {
        (Some(_), _) => routes
            .as_ref()
            .and_then(|r| r.first())
            .and_then(|r| match &r.action {
                Action::Proxy(p) => Some(p.timeouts.tarpit),
                _ => None,
            })
            .unwrap_or(Timeouts::DEFAULT_TARPIT),
        _ => match get(entries, "timeouts") {
            Some(e) => decode_site_timeouts(d, &e.value).unwrap_or(Timeouts::DEFAULT_TARPIT),
            None => Timeouts::DEFAULT_TARPIT,
        },
    };
    Some(Site {
        tarpit: site_tarpit,
        errorfiles: errorfiles?,
        errors: errors?,
        unique_id: unique_id?,
        captures: captures?,
        options: options?,
        compress: compress?,
        cache: cache?,
        client_auth: client_auth?,
        host,
        tls: tls?,
        rate_limit: rate_limit?,
        routes: routes?,
        http: http?,
        response_headers: site_response?,
        acls: acls?,
        http_request: site_req?,
        http_response: site_resp?,
        http_after_response: site_after?,
    })
}

fn default_compress() -> Compress {
    Compress {
        algorithms: vec![CompressAlgo::Brotli, CompressAlgo::Gzip],
        types: Vec::new(),
        min_size: ByteSize(1024),
        level: None,
    }
}

/// `compress: on | off | {algorithms, types, min_size, level}`.
fn decode_compress(d: &mut Diags, node: &Node) -> Option<Option<Compress>> {
    match &node.kind {
        Kind::Scalar { text, .. } if text == "on" => Some(Some(default_compress())),
        Kind::Scalar { text, .. } if text == "off" => Some(None),
        Kind::Map(_) => {
            let entries = fields(d, node, COMPRESS_KEYS)?;
            let mut c = default_compress();
            let mut ok = true;
            if let Some(e) = get(entries, "algorithms") {
                match string_list(d, &e.value, "algorithms") {
                    Some(list) => {
                        c.algorithms.clear();
                        for (name, pos) in list {
                            let a = match name.as_str() {
                                "br" => CompressAlgo::Brotli,
                                "gzip" => CompressAlgo::Gzip,
                                "deflate" => CompressAlgo::Deflate,
                                other => {
                                    d.err(pos, format!("неизвестный алгоритм \"{other}\""), Some("допустимо: br, gzip, deflate".into()));
                                    ok = false;
                                    continue;
                                }
                            };
                            if c.algorithms.contains(&a) {
                                d.err(pos, format!("алгоритм \"{name}\" указан дважды"), None);
                                ok = false;
                            }
                            c.algorithms.push(a);
                        }
                    }
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "types") {
                match string_list(d, &e.value, "types") {
                    Some(list) => {
                        for (t, pos) in list {
                            let valid = t.split_once('/').is_some_and(|(a, b)| {
                                !a.is_empty() && !b.is_empty() && t.bytes().all(|c| c.is_ascii_graphic() && c != b';')
                            });
                            if valid {
                                c.types.push(t.to_ascii_lowercase());
                            } else {
                                d.err(pos, format!("неверный тип содержимого \"{t}\""), Some("вида text/html, text/* или application/json".into()));
                                ok = false;
                            }
                        }
                    }
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "min_size") {
                match typed(d, &e.value, value::parse_size) {
                    Some(v) => c.min_size = v,
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "level") {
                match plain_typed(d, &e.value, "ожидалось целое число", parse_count) {
                    Some(v) if (1..=11).contains(&v) => c.level = Some(v as u32),
                    Some(_) => {
                        d.err(e.value.pos, "level должен быть от 1 до 11", Some("gzip/deflate: 1–9, br: 1–11; больше — ограничивается".into()));
                        ok = false;
                    }
                    None => ok = false,
                }
            }
            ok.then_some(Some(c))
        }
        Kind::Invalid => None,
        _ => {
            d.err(node.pos, "ожидалось on, off или блок", Some("например compress: on".into()));
            None
        }
    }
}

/// `client_auth: { ca: <PEM>, verify: required | optional }`.
fn decode_client_auth(d: &mut Diags, node: &Node) -> Option<ClientAuth> {
    let entries = fields(d, node, CLIENT_AUTH_KEYS)?;
    let ca = required(d, entries, node.pos, "ca").and_then(|n| text(d, n)).map(PathBuf::from);
    let required_ = match get(entries, "verify") {
        Some(e) => match text(d, &e.value) {
            Some("required") => Some(true),
            Some("optional") => Some(false),
            Some(v) => {
                d.err(e.value.pos, format!("недопустимое значение \"{v}\""), Some("допустимо: required, optional".into()));
                None
            }
            None => None,
        },
        None => Some(true),
    };
    Some(ClientAuth { ca: ca?, required: required_? })
}

/// `cache: { size, max_object, max_age, vary }`.
fn decode_cache(d: &mut Diags, node: &Node) -> Option<SiteCache> {
    let entries = fields(d, node, CACHE_KEYS)?;
    let size = required(d, entries, node.pos, "size").and_then(|n| typed(d, n, value::parse_size));
    let max_object = match get(entries, "max_object") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let max_age = match get(entries, "max_age") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(Duration::from_secs(60)),
    };
    let vary = match get(entries, "vary") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let size = size?;
    let max_object = match max_object? {
        Some(m) if m.0 > size.0 / 2 => {
            d.err(node.pos, "max_object не может быть больше половины size", None);
            return None;
        }
        Some(m) => m,
        None => ByteSize((size.0 / 256).max(1)),
    };
    Some(SiteCache { size, max_object, max_age: max_age?, vary: vary? })
}

/// A list of plain strings, with their positions.
fn string_list(d: &mut Diags, node: &Node, what: &str) -> Option<Vec<(String, Pos)>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, format!("список {what} пуст"), None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        out.push((text(d, item)?.to_string(), item.pos));
    }
    Some(out)
}

fn decode_tls(d: &mut Diags, node: &Node) -> Option<TlsMode> {
    match &node.kind {
        Kind::Scalar { text, .. } => match text.as_str() {
            "auto" => Some(TlsMode::Auto),
            "off" => Some(TlsMode::Off),
            other => {
                d.err(
                    node.pos,
                    format!("недопустимое значение \"{other}\""),
                    Some("допустимо: auto, off или блок с полями cert и key".into()),
                );
                None
            }
        },
        Kind::Map(_) => {
            let entries = fields(d, node, MANUAL_TLS_KEYS)?;
            let cert_node = required(d, entries, node.pos, "cert");
            let key_node = required(d, entries, node.pos, "key");
            let cert = cert_node.and_then(|n| path_text(d, n));
            let key = key_node.and_then(|n| path_text(d, n));
            Some(TlsMode::Manual {
                cert: cert?,
                key: key?,
            })
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "недопустимое значение",
                Some("допустимо: auto, off или блок с полями cert и key".into()),
            );
            None
        }
    }
}

fn decode_routes(d: &mut Diags, node: &Node) -> Option<Vec<Route>> {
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
    for item in items {
        let Some((route, pos)) = decode_route(d, item) else {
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
        routes.push((route, pos));
    }
    Some(routes.into_iter().map(|(r, _)| r).collect())
}

fn decode_route(d: &mut Diags, node: &Node) -> Option<(Route, Pos)> {
    let entries = fields(d, node, ROUTE_KEYS)?;
    let pos = node.pos;
    let to = get(entries, "to");
    let redirect = get(entries, "redirect");
    match (to, redirect) {
        (Some(_), Some(_)) => {
            d.err(pos, "to и redirect нельзя использовать вместе", None);
            return None;
        }
        (None, None) => {
            d.err(pos, "маршрут должен содержать to или redirect", None);
            return None;
        }
        _ => {}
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

    let action = match redirect {
        Some(r) => {
            for key in ["balance", "health", "timeouts", "headers", "backend_tls", "cookie", "retries", "retry_on", "redispatch", "persist", "use_server", "force_persist", "ignore_persist", "allbackups", "prefer_last_server", "fullconn", "pool_max_conn", "pool_purge_delay"] {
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
        None => decode_proxy(d, entries, to?),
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
    let route_resp = match get(entries, "http_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let route_after = match get(entries, "http_after_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };

    Some((
        Route {
            matcher: Matcher {
                path: path?,
                methods: methods?,
                headers: headers?,
                query: query?,
            },
            action: action?,
            headers: rules?,
            response_headers: response_rules?,
            http_request: route_req?,
            http_response: route_resp?,
            http_after_response: route_after?,
        },
        pos,
    ))
}

fn decode_proxy(d: &mut Diags, entries: &[Entry], to: &Entry) -> Option<Action> {
    let backends = decode_backends(d, &to.value);
    let balance = match get(entries, "balance") {
        Some(e) => plain_or_text_balance(d, &e.value),
        None => Some(Balance::RoundRobin),
    };
    let health = match get(entries, "health") {
        Some(e) => decode_health(d, &e.value, false),
        None => Some(default_http_health()),
    };
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_http_timeouts(d, &e.value),
        None => Some(default_timeouts()),
    };
    let backend_tls = match get(entries, "backend_tls") {
        Some(e) => decode_backend_tls(d, &e.value),
        None => Some(BackendTls::default()),
    };
    let cookie = match get(entries, "cookie") {
        Some(e) => decode_cookie(d, &e.value).map(Some),
        None => Some(None),
    };
    let retries = match get(entries, "retries") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_retries),
        None => Some(3),
    };
    let retry_on = match get(entries, "retry_on") {
        Some(e) => decode_retry_on(d, &e.value),
        None => Some(RetryOn::default()),
    };
    let redispatch = match get(entries, "redispatch") {
        Some(e) => decode_redispatch(d, &e.value),
        None => Some(None),
    };
    let persist = match get(entries, "persist") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let use_server = match get(entries, "use_server") {
        Some(e) => decode_use_server(d, &e.value),
        None => Some(Vec::new()),
    };
    let force_persist = match get(entries, "force_persist") {
        Some(e) => decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let ignore_persist = match get(entries, "ignore_persist") {
        Some(e) => decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let allbackups = match get(entries, "allbackups") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let prefer_last_server = match get(entries, "prefer_last_server") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let fullconn = match get(entries, "fullconn") {
        Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
        None => Some(None),
    };
    let pool_max_conn = match get(entries, "pool_max_conn") {
        Some(e) => decode_pool_max_conn(d, &e.value),
        None => Some(None),
    };
    let pool_purge_delay = match get(entries, "pool_purge_delay") {
        Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
        None => Some(None),
    };
    let backends = backends?;
    let (use_server, force_persist, ignore_persist) = (use_server?, force_persist?, ignore_persist?);
    let (allbackups, prefer_last_server, fullconn, pool_max_conn, pool_purge_delay) =
        (allbackups?, prefer_last_server?, fullconn?, pool_max_conn?, pool_purge_delay?);
    if !check_minconn(d, &backends, fullconn, to.value.pos) {
        return None;
    }
    if !check_server_names(d, &backends, &use_server, to.value.pos) {
        return None;
    }
    Some(Action::Proxy(Proxy {
        backends,
        allbackups,
        prefer_last_server,
        fullconn,
        pool_max_conn,
        pool_purge_delay,
        use_server,
        force_persist,
        ignore_persist,
        balance: balance?,
        health: health?,
        timeouts: timeouts?,
        backend_tls: backend_tls?,
        cookie: cookie?,
        retries: retries?,
        retry_on: retry_on?,
        redispatch: redispatch?,
        persist: persist?,
    }))
}

/// `cookie: { name, mode, indirect, nocache, httponly, secure, domain, maxidle, maxlife,
/// dynamic, dynamic_cookie_key }`. Only `mode: insert` (the default) is implemented.
fn decode_cookie(d: &mut Diags, node: &Node) -> Option<CookiePersist> {
    let entries = fields(d, node, COOKIE_KEYS)?;
    let mut ok = true;
    let name = match get(entries, "name") {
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
    };
    let mut mode = CookieMode::Insert;
    if let Some(e) = get(entries, "mode") {
        match text(d, &e.value) {
            Some("insert") => mode = CookieMode::Insert,
            Some("rewrite") => mode = CookieMode::Rewrite,
            Some("prefix") => mode = CookieMode::Prefix,
            _ => {
                d.err(e.value.pos, "неизвестный режим cookie, допустимо: insert, rewrite, prefix", None);
                ok = false;
            }
        }
    }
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
    let domain = match get(entries, "domain") {
        Some(e) => match text(d, &e.value) {
            Some(dom) if !dom.is_empty() && dom.len() <= 253 && dom.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => {
                Some(dom.to_ascii_lowercase())
            }
            Some(dom) => {
                d.err(e.value.pos, format!("неверный домен cookie \"{dom}\""), None);
                ok = false;
                None
            }
            None => {
                ok = false;
                None
            }
        },
        None => None,
    };
    let maxidle = match get(entries, "maxidle") {
        Some(e) => match typed(d, &e.value, value::parse_duration) {
            Some(v) => Some(v),
            None => {
                ok = false;
                None
            }
        },
        None => None,
    };
    let maxlife = match get(entries, "maxlife") {
        Some(e) => match typed(d, &e.value, value::parse_duration) {
            Some(v) => Some(v),
            None => {
                ok = false;
                None
            }
        },
        None => None,
    };
    let dynamic_cookie_key = match (dynamic, get(entries, "dynamic_cookie_key")) {
        (true, Some(e)) => match text(d, &e.value) {
            Some(k) => Some(k.to_string()),
            None => {
                ok = false;
                None
            }
        },
        (true, None) => {
            d.err(node.pos, "dynamic: true требует dynamic_cookie_key", None);
            ok = false;
            None
        }
        (false, Some(e)) => {
            d.err(e.key_pos, "dynamic_cookie_key имеет смысл только с dynamic: true", None);
            ok = false;
            None
        }
        (false, None) => None,
    };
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

/// `use_server`: строки `имя`, `имя if <условие>`, `имя unless <условие>`.
fn decode_use_server(d: &mut Diags, node: &Node) -> Option<Vec<UseServer>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        let t = text(d, item)?;
        let mut parts = t.splitn(2, char::is_whitespace);
        let server = parts.next().unwrap_or_default().to_string();
        let rest = parts.next().map(str::trim).filter(|r| !r.is_empty());
        if server.is_empty() {
            d.err(item.pos, "use_server: не указан сервер", None);
            ok = false;
            continue;
        }
        let cond = match rest {
            None => None,
            Some(r) if r.starts_with("if ") || r.starts_with("unless ") => Some(r.to_string()),
            Some(r) => {
                d.err(item.pos, format!("use_server: после имени сервера ждали if или unless, а не \"{r}\""), None);
                ok = false;
                None
            }
        };
        out.push(UseServer { server, cond });
    }
    ok.then_some(out)
}

/// `force_persist` / `ignore_persist`: каждая строка — `if <условие>` или `unless <условие>`.
fn decode_conditions(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        let t = text(d, item)?.trim();
        if t.starts_with("if ") || t.starts_with("unless ") {
            out.push(t.to_string());
        } else {
            d.err(item.pos, format!("условие должно начинаться с if или unless: \"{t}\""), None);
            ok = false;
        }
    }
    ok.then_some(out)
}

/// `pool_max_conn`: `-1` — без лимита (`None`), `0` и больше — лимит.
fn decode_pool_max_conn(d: &mut Diags, node: &Node) -> Option<Option<u32>> {
    let t = text(d, node)?;
    match t.parse::<i64>() {
        Ok(-1) => Some(None),
        Ok(n) if (0..=i64::from(u32::MAX)).contains(&n) => Some(Some(n as u32)),
        _ => {
            d.err(node.pos, format!("pool_max_conn: ожидалось -1 или целое число от 0, а не \"{t}\""), None);
            None
        }
    }
}

/// `minconn` требует `max_connections` не меньше и `fullconn` у маршрута.
fn check_minconn(d: &mut Diags, backends: &[Backend], fullconn: Option<u32>, pos: Pos) -> bool {
    let mut ok = true;
    for b in backends {
        if let Some(min) = b.minconn {
            match b.max_connections {
                Some(max) if min <= max => {}
                Some(max) => {
                    d.err(pos, format!("minconn {min} больше max_connections {max}"), None);
                    ok = false;
                }
                None => {
                    d.err(pos, "minconn имеет смысл только с max_connections", None);
                    ok = false;
                }
            }
            if fullconn.is_none() {
                d.err(pos, "minconn имеет смысл только с fullconn у маршрута", None);
                ok = false;
            }
        }
    }
    ok
}

/// Backend names are unique in a route, and every `use_server` names one of them.
fn check_server_names(d: &mut Diags, backends: &[Backend], use_server: &[UseServer], pos: Pos) -> bool {
    let mut ok = true;
    let mut seen: Vec<&str> = Vec::new();
    for name in backends.iter().filter_map(|b| b.name.as_deref()) {
        if seen.contains(&name) {
            d.err(pos, format!("имя сервера \"{name}\" уже есть в этом маршруте"), None);
            ok = false;
        }
        seen.push(name);
    }
    for u in use_server {
        if !seen.contains(&u.server.as_str()) {
            d.err(pos, format!("use_server: нет бэкенда с именем \"{}\"", u.server), Some("задайте name: у бэкенда в to".into()));
            ok = false;
        }
    }
    ok
}

/// `retry_on`: список слов через пробел или YAML-список. `none` — без повторов вовсе.
fn decode_retry_on(d: &mut Diags, node: &Node) -> Option<RetryOn> {
    let mut words: Vec<String> = Vec::new();
    match &node.kind {
        Kind::Seq(items) => {
            for item in items {
                words.push(text(d, item)?.to_string());
            }
        }
        _ => words.push(text(d, node)?.to_string()),
    }
    let tokens: Vec<String> = words.iter().flat_map(|w| w.split_whitespace().map(str::to_string)).collect();
    if tokens.is_empty() {
        d.err(node.pos, "retry-on пуст", None);
        return None;
    }
    if tokens.iter().any(|t| t == "none") && tokens.len() > 1 {
        d.err(node.pos, "none нельзя сочетать с другими значениями retry_on", None);
        return None;
    }
    let mut r = RetryOn {
        conn_failure: false,
        empty_response: false,
        junk_response: false,
        response_timeout: false,
        zero_rtt_rejected: false,
        statuses: Vec::new(),
    };
    let mut ok = true;
    for t in &tokens {
        match t.as_str() {
            "none" => {}
            "conn-failure" => r.conn_failure = true,
            "empty-response" => r.empty_response = true,
            "junk-response" => r.junk_response = true,
            "response-timeout" => r.response_timeout = true,
            "0rtt-rejected" => r.zero_rtt_rejected = true,
            "all-retryable-errors" => {
                r.conn_failure = true;
                r.empty_response = true;
                r.junk_response = true;
                r.response_timeout = true;
                r.zero_rtt_rejected = true;
            }
            code => match code.parse::<u16>() {
                Ok(c) if RETRY_STATUSES.contains(&c) => {
                    if !r.statuses.contains(&c) {
                        r.statuses.push(c);
                    }
                }
                _ => {
                    d.err(
                        node.pos,
                        format!("неизвестное значение retry_on \"{t}\""),
                        Some("допустимо: none, conn-failure, empty-response, junk-response, response-timeout, 0rtt-rejected, all-retryable-errors или код 401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504".into()),
                    );
                    ok = false;
                }
            },
        }
    }
    ok.then_some(r)
}

/// Коды статуса, на которых HAProxy повторяет (`retry-on <код>`).
const RETRY_STATUSES: &[u16] = &[401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504];

/// `redispatch: true | false | <целое>`. `true` — на последнем повторе (-1), целое — интервал,
/// `0` и `false` — выключено.
fn decode_redispatch(d: &mut Diags, node: &Node) -> Option<Option<i32>> {
    let t = text(d, node)?;
    match t {
        "true" => Some(Some(-1)),
        "false" => Some(None),
        _ => match t.parse::<i32>() {
            Ok(0) => Some(None),
            Ok(n) => Some(Some(n)),
            Err(_) => {
                d.err(node.pos, format!("redispatch: ожидалось true, false или целое число, не \"{t}\""), None);
                None
            }
        },
    }
}

/// Значение cookie сервера: непустое, безопасное в заголовке `Set-Cookie` и в `Cookie`.
fn server_cookie(d: &mut Diags, node: &Node) -> Option<String> {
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

/// `backend_tls: { verify, ca, sni }`.
fn decode_backend_tls(d: &mut Diags, node: &Node) -> Option<BackendTls> {
    let entries = fields(d, node, BACKEND_TLS_KEYS)?;
    let mut t = BackendTls::default();
    let mut ok = true;
    if let Some(e) = get(entries, "verify") {
        match bool_value(d, &e.value) {
            Some(v) => t.verify = v,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "ca") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') || p.starts_with('.') || !p.is_empty() => t.ca = Some(PathBuf::from(p)),
            _ => ok = false,
        }
    }
    if let Some(e) = get(entries, "sni") {
        match text(d, &e.value) {
            Some(n) if !n.is_empty() && n.len() <= 253 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) => {
                t.sni = Some(n.to_ascii_lowercase());
            }
            Some(n) => {
                d.err(e.value.pos, format!("неверное имя SNI \"{n}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if !t.verify && t.ca.is_some() {
        d.err(node.pos, "ca не имеет смысла при verify: false", None);
        ok = false;
    }
    ok.then_some(t)
}

fn plain_or_text_balance(d: &mut Diags, node: &Node) -> Option<Balance> {
    typed(d, node, value::parse_balance)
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

/// Список строк правил (`http_request`, `http_response`). Синтаксис проверяется позже, при
/// сборке сервиса; здесь — только форма и позиции.
fn decode_rule_list(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, Some("каждое правило — строка, например \"deny if { src 10.0.0.0/8 }\"".into()));
            return None;
        }
    };
    let mut out = Vec::new();
    for item in items {
        let Some(t) = text(d, item) else { continue };
        if t.trim().is_empty() {
            d.err(item.pos, "пустое правило", None);
            continue;
        }
        out.push(RuleText { text: t.to_string(), file: d.file().to_string(), line: item.pos.line, col: item.pos.col });
    }
    Some(out)
}

/// `acls`: блок имя → тело ACL.
fn decode_acls(d: &mut Diags, node: &Node) -> Option<Vec<NamedText>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let name_ok = !e.key.is_empty()
            && e.key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
        if !name_ok {
            d.err(e.key_pos, format!("неверное имя ACL \"{}\"", e.key), Some("допустимы буквы, цифры, _ - . :".into()));
            continue;
        }
        let Some(t) = text(d, &e.value) else { continue };
        out.push(NamedText {
            name: e.key.clone(),
            body: RuleText { text: t.to_string(), file: d.file().to_string(), line: e.value.pos.line, col: e.value.pos.col },
        });
    }
    Some(out)
}

/// Условия по заголовкам (`header`) или параметрам (`query`). `*` — наличие, иначе точное значение.
fn decode_matchers(
    d: &mut Diags,
    entry: Option<&Entry>,
    is_header: bool,
) -> Option<Vec<(String, ValueMatch)>> {
    let Some(entry) = entry else {
        return Some(Vec::new());
    };
    let entries = block(d, &entry.value)?;
    let mut out: Vec<(String, ValueMatch)> = Vec::new();
    let mut seen: HashMap<String, Pos> = HashMap::new();
    for e in entries {
        let name = if is_header {
            match value::header_name(&e.key) {
                Ok(n) => n,
                Err(err) => {
                    d.err(e.key_pos, err.message, err.hint);
                    continue;
                }
            }
        } else {
            if e.key.is_empty()
                || e.key
                    .chars()
                    .any(|c| c.is_whitespace() || c == '=' || c == '&')
            {
                d.err(
                    e.key_pos,
                    format!("неверное имя параметра \"{}\"", e.key),
                    None,
                );
                continue;
            }
            e.key.clone()
        };
        if let Some(first) = seen.get(&name) {
            d.err(
                e.key_pos,
                format!("\"{name}\" уже указан"),
                Some(first_at(*first)),
            );
            continue;
        }
        seen.insert(name.clone(), e.key_pos);
        let Some(v) = text(d, &e.value) else { continue };
        let vm = if v == "*" {
            ValueMatch::Present
        } else {
            ValueMatch::Exact(v.to_string())
        };
        out.push((name, vm));
    }
    Some(out)
}

fn decode_header_rules(d: &mut Diags, node: &Node) -> Option<HeaderRules> {
    let entries = fields(d, node, HEADER_RULE_KEYS)?;
    let mut rules = HeaderRules::default();
    if let Some(e) = get(entries, "set") {
        let pairs = block(d, &e.value);
        for pair in pairs.unwrap_or(&[]) {
            let name = match value::header_name(&pair.key) {
                Ok(n) => n,
                Err(err) => {
                    d.err(pair.key_pos, err.message, err.hint);
                    continue;
                }
            };
            let Some(v) = text(d, &pair.value) else {
                continue;
            };
            if v.chars().any(char::is_control) {
                d.err(
                    pair.value.pos,
                    "значение заголовка содержит недопустимые символы",
                    None,
                );
                continue;
            }
            rules.set.push((name, v.to_string()));
        }
    }
    if let Some(e) = get(entries, "remove") {
        match &e.value.kind {
            Kind::Seq(items) => {
                for item in items {
                    let Some(n) = text(d, item) else { continue };
                    match value::header_name(n) {
                        Ok(name) => rules.remove.push(name),
                        Err(err) => d.err(item.pos, err.message, err.hint),
                    }
                }
            }
            Kind::Invalid => {}
            Kind::Null => null_error(d, &e.value),
            _ => d.err(e.value.pos, LIST_MSG, None),
        }
    }
    Some(rules)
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

fn is_http_url(s: &str) -> bool {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    match rest {
        Some(r) => !r.is_empty() && !s.chars().any(char::is_whitespace),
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

// ---------------------------------------------------------------------------
// Бэкенды и проверки здоровья
// ---------------------------------------------------------------------------

/// `to`: список, один адрес или один блок.
fn decode_backends(d: &mut Diags, node: &Node) -> Option<Vec<Backend>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => {
            if items.is_empty() {
                d.err(node.pos, "список to пуст", None);
                return None;
            }
            items.iter().collect()
        }
        Kind::Scalar { .. } | Kind::Map(_) => vec![node],
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Invalid => return None,
    };
    let mut out: Vec<(Backend, Pos)> = Vec::new();
    for item in items {
        let Some((backend, raw)) = decode_backend(d, item) else {
            continue;
        };
        if let Some((_, first)) = out.iter().find(|(b, _)| b.addr == backend.addr) {
            d.err(
                item.pos,
                format!("адрес \"{raw}\" уже есть в списке to"),
                Some(first_at(*first)),
            );
            continue;
        }
        out.push((backend, item.pos));
    }
    Some(out.into_iter().map(|(b, _)| b).collect())
}

/// Один бэкенд. Возвращает сам бэкенд и исходный текст адреса для сообщений.
fn decode_backend(d: &mut Diags, node: &Node) -> Option<(Backend, String)> {
    match &node.kind {
        Kind::Scalar { text, .. } => {
            let (tls, rest) = backend_scheme(text);
            let addr = backend_addr(d, node, &rest)?;
            Some((
                Backend { tls, ..Backend::new(addr) },
                text.clone(),
            ))
        }
        Kind::Map(_) => {
            let entries = fields(d, node, BACKEND_KEYS)?;
            let mut scheme_tls = false;
            let addr_found = required(d, entries, node.pos, "addr").and_then(|n| {
                let t = text(d, n)?;
                let (tls, rest) = backend_scheme(t);
                scheme_tls = tls;
                backend_addr(d, n, &rest).map(|a| (a, t.to_string()))
            });
            let tls = match get(entries, "tls") {
                Some(e) => bool_value(d, &e.value).map(|v| v || scheme_tls),
                None => Some(scheme_tls),
            };
            let slowstart = match get(entries, "slowstart") {
                Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
                None => Some(None),
            };
            let (addr, addr_text) = match addr_found {
                Some((a, raw)) => (Some(a), raw),
                None => (None, String::new()),
            };
            let weight = match get(entries, "weight") {
                Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_weight),
                None => Some(1),
            };
            let backup = match get(entries, "backup") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let max_connections = match get(entries, "max_connections") {
                Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
                None => Some(None),
            };
            let cookie = match get(entries, "cookie") {
                Some(e) => server_cookie(d, &e.value).map(Some),
                None => Some(None),
            };
            let minconn = match get(entries, "minconn") {
                Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
                None => Some(None),
            };
            let name_of = match get(entries, "name") {
                Some(e) => server_cookie(d, &e.value).map(Some),
                None => Some(None),
            };
            Some((
                Backend {
                    addr: addr?,
                    weight: weight?,
                    backup: backup?,
                    max_connections: max_connections?,
                    tls: tls?,
                    slowstart: slowstart?,
                    cookie: cookie?,
                    name: name_of?,
                    minconn: minconn?,
                },
                addr_text,
            ))
        }
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "ожидался адрес или блок вида ключ: значение",
                None,
            );
            None
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
    }
}

/// `https://host[:port]` → TLS, port 443 by default; `http://host[:port]` → port 80. Anything
/// else is passed on unchanged.
fn backend_scheme(t: &str) -> (bool, String) {
    let (tls, rest, default_port) = if let Some(r) = t.strip_prefix("https://") {
        (true, r, 443)
    } else if let Some(r) = t.strip_prefix("http://") {
        (false, r, 80)
    } else {
        return (false, t.to_string());
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let has_port = if rest.starts_with('[') { rest.contains("]:") } else { rest.contains(':') };
    (tls, if has_port { rest.to_string() } else { format!("{rest}:{default_port}") })
}

fn backend_addr(d: &mut Diags, node: &Node, t: &str) -> Option<Address> {
    let addr = report(d, node.pos, value::parse_address(t))?;
    if let Address::Any { .. } = addr {
        d.err(node.pos, "для бэкенда нужен хост: host:port", None);
        return None;
    }
    Some(addr)
}

/// Проверка здоровья. `off` выключает, блок задаёт поля. `tcp` — без `path`.
fn decode_health(d: &mut Diags, node: &Node, tcp: bool) -> Option<HealthCheck> {
    let mut hc = if tcp {
        default_tcp_health()
    } else {
        default_http_health()
    };
    let allowed = if tcp {
        TCP_HEALTH_KEYS
    } else {
        HTTP_HEALTH_KEYS
    };
    match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => {
            hc.enabled = false;
            Some(hc)
        }
        Kind::Scalar { text, .. } => {
            let hint = if tcp {
                "допустимо: off или блок с полями every, timeout, rise, fall"
            } else {
                "допустимо: off или блок с полями path, every, timeout, rise, fall"
            };
            d.err(
                node.pos,
                format!("недопустимое значение \"{text}\""),
                Some(hint.into()),
            );
            None
        }
        Kind::Map(_) => {
            let entries = fields(d, node, allowed)?;
            if let Some(e) = get(entries, "path") {
                let p = path_plain(d, &e.value);
                if let Some(p) = p {
                    hc.path = Some(p);
                }
            }
            if let Some(e) = get(entries, "every") {
                hc.every = typed(d, &e.value, value::parse_duration).unwrap_or(hc.every);
            }
            if let Some(e) = get(entries, "timeout") {
                hc.timeout = typed(d, &e.value, value::parse_duration).unwrap_or(hc.timeout);
            }
            if let Some(e) = get(entries, "rise") {
                hc.rise = count_at_least_one(d, &e.value, "rise").unwrap_or(hc.rise);
            }
            if let Some(e) = get(entries, "fall") {
                hc.fall = count_at_least_one(d, &e.value, "fall").unwrap_or(hc.fall);
            }
            decode_health_extra(d, entries, &mut hc, tcp);
            Some(hc)
        }
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "недопустимое значение",
                Some("допустимо: off или блок".into()),
            );
            None
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
    }
}

fn path_plain(d: &mut Diags, node: &Node) -> Option<String> {
    let p = text(d, node)?;
    if !p.starts_with('/') {
        d.err(node.pos, "путь должен начинаться с \"/\"", None);
        return None;
    }
    Some(p.to_string())
}

fn count_at_least_one(d: &mut Diags, node: &Node, name: &str) -> Option<u32> {
    let n = plain_typed(d, node, "ожидалось целое число", parse_count)?;
    if n == 0 {
        d.err(node.pos, format!("{name} должен быть не меньше 1"), None);
        return None;
    }
    match u32::try_from(n) {
        Ok(v) => Some(v),
        Err(_) => {
            d.err(node.pos, format!("{name} слишком большой"), None);
            None
        }
    }
}

/// Ключи проверки здоровья сверх every/timeout/rise/fall: тайминги, вид, правила, агент.
/// Ошибки пишутся в `d`; при ошибке поле остаётся по умолчанию (конфиг всё равно не пройдёт).
fn decode_health_extra(d: &mut Diags, entries: &[Entry], hc: &mut HealthCheck, tcp: bool) {
    if let Some(e) = get(entries, "fastinter") {
        hc.fastinter = typed(d, &e.value, value::parse_duration);
    }
    if let Some(e) = get(entries, "downinter") {
        hc.downinter = typed(d, &e.value, value::parse_duration);
    }
    if let Some(e) = get(entries, "init_state") {
        hc.init_state = decode_init_state(d, &e.value).unwrap_or(hc.init_state);
    }
    if let Some(e) = get(entries, "log_checks") {
        hc.log_checks = bool_value(d, &e.value).unwrap_or(false);
    }
    match get(entries, "type") {
        Some(e) => hc.kind = decode_check_kind(d, &e.value, tcp).unwrap_or(hc.kind),
        // A `tcp:` sequence without `type` is a TCP check, not the route's HTTP default.
        None if get(entries, "tcp").is_some() => hc.kind = CheckKind::Tcp,
        None => {}
    }
    if let Some(e) = get(entries, "expect") {
        hc.expect = decode_expect(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "disable_on_404") {
        hc.disable_on_404 = bool_value(d, &e.value).unwrap_or(false);
    }
    if let Some(e) = get(entries, "tcp") {
        hc.tcp_steps = decode_tcp_steps(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "agent") {
        hc.agent = decode_agent(d, &e.value);
    }
    if let Some(m) = get(entries, "method").and_then(|e| decode_method(d, &e.value)) {
        hc.method = m;
    }
    if let Some(e) = get(entries, "host") {
        hc.host = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "headers") {
        hc.headers = decode_check_headers(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "sni") {
        hc.sni = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "observe") {
        hc.observe = decode_observe(d, &e.value, tcp).ok().flatten();
    }
    if let Some(e) = get(entries, "error_limit") {
        hc.error_limit = count_at_least_one(d, &e.value, "error_limit").unwrap_or(hc.error_limit);
    }
    if let Some(e) = get(entries, "on_error") {
        hc.on_error = decode_on_error(d, &e.value).unwrap_or(hc.on_error);
    }
}

fn decode_method(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_uppercase()) {
        d.err(node.pos, format!("недопустимый метод \"{t}\""), Some("например GET или HEAD".into()));
        return None;
    }
    Some(t.to_string())
}

/// `headers: {имя: значение}` для запроса проверки.
fn decode_check_headers(d: &mut Diags, node: &Node) -> Option<Vec<(String, String)>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let valid = !e.key.is_empty() && e.key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            d.err(e.key_pos, format!("недопустимое имя заголовка \"{}\"", e.key), None);
            return None;
        }
        out.push((e.key.clone(), text(d, &e.value)?.to_string()));
    }
    Some(out)
}

/// `observe`: `layer4` или `layer7` (layer7 только у маршрута, где есть HTTP-ответы).
fn decode_observe(d: &mut Diags, node: &Node, tcp: bool) -> Result<Option<ObserveMode>, ()> {
    let Some(t) = plain(d, node, "ожидался режим observe") else { return Err(()) };
    match t {
        "layer4" => Ok(Some(ObserveMode::Layer4)),
        "layer7" if !tcp => Ok(Some(ObserveMode::Layer7)),
        "layer7" => {
            d.err(node.pos, "observe layer7 задаётся только для маршрута", None);
            Err(())
        }
        _ => {
            d.err(node.pos, format!("недопустимый режим \"{t}\""), Some("допустимо: layer4, layer7".into()));
            Err(())
        }
    }
}

fn decode_on_error(d: &mut Diags, node: &Node) -> Option<OnError> {
    let t = plain(d, node, "ожидался режим on_error")?;
    match t {
        "fastinter" => Some(OnError::FastInter),
        "fail-check" => Some(OnError::FailCheck),
        "sudden-death" => Some(OnError::SuddenDeath),
        "mark-down" => Some(OnError::MarkDown),
        _ => {
            d.err(
                node.pos,
                format!("недопустимый режим \"{t}\""),
                Some("допустимо: fastinter, fail-check, sudden-death, mark-down".into()),
            );
            None
        }
    }
}

fn decode_init_state(d: &mut Diags, node: &Node) -> Option<InitState> {
    let t = plain(d, node, "ожидалось состояние")?;
    match t {
        "up" => Some(InitState::Up),
        "down" => Some(InitState::Down),
        "fully-up" => Some(InitState::FullyUp),
        "fully-down" => Some(InitState::FullyDown),
        _ => {
            d.err(
                node.pos,
                format!("недопустимое состояние \"{t}\""),
                Some("допустимо: up, down, fully-up, fully-down".into()),
            );
            None
        }
    }
}

fn decode_check_kind(d: &mut Diags, node: &Node, tcp: bool) -> Option<CheckKind> {
    let t = plain(d, node, "ожидался вид проверки")?;
    match t {
        "tcp" => Some(CheckKind::Tcp),
        "redis" => Some(CheckKind::Redis),
        "smtp" => Some(CheckKind::Smtp),
        "http" if !tcp => Some(CheckKind::Http),
        "http" => {
            d.err(node.pos, "вид \"http\" задаётся только для маршрута", None);
            None
        }
        "mysql" | "pgsql" | "ldap" | "ssl_hello" => {
            d.err(
                node.pos,
                format!("вид \"{t}\" пока не поддерживается"),
                Some("поддерживаются: tcp, http (маршрут), redis, smtp".into()),
            );
            None
        }
        _ => {
            d.err(
                node.pos,
                format!("неизвестный вид проверки \"{t}\""),
                Some("допустимо: tcp, http (маршрут), redis, smtp".into()),
            );
            None
        }
    }
}

/// `expect`: список правил. Каждое правило — блок с одним ключом; префикс `!` инвертирует.
fn decode_expect(d: &mut Diags, node: &Node) -> Option<Vec<HttpRule>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    let mut out = Vec::new();
    for item in items {
        let Some(entries) = block(d, item) else { continue };
        let [entry] = entries else {
            d.err(
                item.pos,
                "правило expect задаётся одним ключом",
                Some("например {status: \"200-399\"} или {\"!string\": \"down\"}".into()),
            );
            continue;
        };
        let (negate, key) = match entry.key.strip_prefix('!') {
            Some(k) => (true, k),
            None => (false, entry.key.as_str()),
        };
        let test = match key {
            "status" => text(d, &entry.value).and_then(|t| match crate::health_parse::parse_status_list(t) {
                Ok(v) => Some(HttpTest::Status(v)),
                Err(m) => {
                    d.err(entry.value.pos, m, None);
                    None
                }
            }),
            "rstatus" => regex_text(d, &entry.value).map(HttpTest::RStatus),
            "string" => text(d, &entry.value).and_then(|t| {
                if t.is_empty() {
                    d.err(entry.value.pos, "пустая строка для string", None);
                    return None;
                }
                Some(HttpTest::String(t.as_bytes().to_vec()))
            }),
            "rstring" => regex_text(d, &entry.value).map(HttpTest::RString),
            "header" => decode_header_test(d, &entry.value),
            _ => {
                d.err(
                    entry.key_pos,
                    format!("неизвестное правило \"{key}\""),
                    Some("допустимо: status, rstatus, string, rstring, header; префикс \"!\" инвертирует".into()),
                );
                None
            }
        };
        if let Some(test) = test {
            out.push(HttpRule { negate, test });
        }
    }
    Some(out)
}

fn decode_header_test(d: &mut Diags, node: &Node) -> Option<HttpTest> {
    let entries = fields(d, node, &["name", "value"])?;
    let name = required(d, entries, node.pos, "name")?;
    let name = text(d, name)?;
    if name.is_empty() {
        d.err(node.pos, "имя заголовка не может быть пустым", None);
        return None;
    }
    let value = match get(entries, "value") {
        Some(e) => Some(text(d, &e.value)?.to_string()),
        None => None,
    };
    Some(HttpTest::Header { name: name.to_string(), value })
}

fn regex_text(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    match crate::health_parse::validate_regex(t) {
        Ok(()) => Some(t.to_string()),
        Err(m) => {
            d.err(node.pos, m, None);
            None
        }
    }
}

/// `tcp`: шаги `{send: ...}`, `{send_binary: hex}`, `{expect: {string|rstring|binary: ...}}`.
fn decode_tcp_steps(d: &mut Diags, node: &Node) -> Option<Vec<TcpStep>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список tcp пуст", None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let entries = block(d, item)?;
        let [entry] = entries else {
            d.err(item.pos, "шаг tcp задаётся одним ключом", Some("send, send_binary или expect".into()));
            return None;
        };
        let step = match entry.key.as_str() {
            "send" => {
                let t = text(d, &entry.value)?;
                match crate::health_parse::parse_escaped(t) {
                    Ok(b) => TcpStep::Send(b),
                    Err(m) => {
                        d.err(entry.value.pos, m, None);
                        return None;
                    }
                }
            }
            "send_binary" => {
                let t = text(d, &entry.value)?;
                match crate::health_parse::parse_hex(t) {
                    Ok(b) => TcpStep::Send(b),
                    Err(m) => {
                        d.err(entry.value.pos, m, None);
                        return None;
                    }
                }
            }
            "expect" => TcpStep::Expect(decode_tcp_expect(d, &entry.value)?),
            "connect" => {
                d.err(
                    entry.key_pos,
                    "шаг connect пока не поддерживается",
                    Some("порт и TLS проверки берутся из сервера".into()),
                );
                return None;
            }
            other => {
                d.err(entry.key_pos, format!("неизвестный шаг \"{other}\""), Some("допустимо: send, send_binary, expect".into()));
                return None;
            }
        };
        out.push(step);
    }
    Some(out)
}

fn decode_tcp_expect(d: &mut Diags, node: &Node) -> Option<TcpExpect> {
    let entries = block(d, node)?;
    let [entry] = entries else {
        d.err(node.pos, "expect задаётся одним ключом", Some("string, rstring или binary".into()));
        return None;
    };
    match entry.key.as_str() {
        "string" => Some(TcpExpect::String(text(d, &entry.value)?.as_bytes().to_vec())),
        "rstring" => regex_text(d, &entry.value).map(TcpExpect::RString),
        "binary" => {
            let t = text(d, &entry.value)?;
            match crate::health_parse::parse_hex(t) {
                Ok(b) => Some(TcpExpect::Binary(b)),
                Err(m) => {
                    d.err(entry.value.pos, m, None);
                    None
                }
            }
        }
        other => {
            d.err(entry.key_pos, format!("неизвестный expect \"{other}\""), Some("допустимо: string, rstring, binary".into()));
            None
        }
    }
}

/// `agent: {port, inter, send}`. `inter` по умолчанию 2s, как у HAProxy `agent-inter`.
fn decode_agent(d: &mut Diags, node: &Node) -> Option<AgentCheck> {
    let entries = fields(d, node, &["port", "inter", "send"])?;
    let port_node = required(d, entries, node.pos, "port")?;
    let port = typed(d, port_node, value::parse_port)?;
    let inter = match get(entries, "inter") {
        Some(e) => {
            let v = typed(d, &e.value, value::parse_duration)?;
            if v.is_zero() {
                d.err(e.value.pos, "inter должен быть больше 0", None);
                return None;
            }
            v
        }
        None => Duration::from_secs(2),
    };
    let send = match get(entries, "send") {
        Some(e) => {
            let t = text(d, &e.value)?;
            match crate::health_parse::parse_escaped(t) {
                Ok(b) => Some(b),
                Err(m) => {
                    d.err(e.value.pos, m, None);
                    return None;
                }
            }
        }
        None => None,
    };
    Some(AgentCheck { port, inter, send })
}

fn decode_http_timeouts(d: &mut Diags, node: &Node) -> Option<Timeouts> {
    let entries = fields(d, node, HTTP_TIMEOUT_KEYS)?;
    let mut t = default_timeouts();
    let mut ok = true;
    for (key, slot) in [
        ("connect", &mut t.connect),
        ("request", &mut t.request),
        ("idle", &mut t.idle),
        ("queue", &mut t.queue),
        ("tarpit", &mut t.tarpit),
    ] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    ok.then_some(t)
}

fn decode_tcp_timeouts(d: &mut Diags, node: &Node) -> Option<TcpTimeouts> {
    let entries = fields(d, node, TCP_TIMEOUT_KEYS)?;
    let mut t = default_tcp_timeouts();
    let mut ok = true;
    for (key, slot) in [("connect", &mut t.connect), ("idle", &mut t.idle), ("queue", &mut t.queue)] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    ok.then_some(t)
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

fn decode_tcp_list(d: &mut Diags, node: &Node) -> Vec<(TcpListener, Pos)> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return Vec::new(),
        Kind::Null => {
            null_error(d, node);
            return Vec::new();
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, None);
            return Vec::new();
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список tcp пуст", None);
        return Vec::new();
    }
    items
        .iter()
        .filter_map(|item| decode_tcp_listener(d, item))
        .collect()
}

fn decode_tcp_listener(d: &mut Diags, node: &Node) -> Option<(TcpListener, Pos)> {
    let entries = fields(d, node, TCP_KEYS)?;
    let listen_node = required(d, entries, node.pos, "listen");
    let to_node = required(d, entries, node.pos, "to");

    let listen = listen_node.and_then(|n| decode_listener(d, n, Role::Tcp).map(|(a, o)| (a, o, n.pos)));
    let backends = to_node.and_then(|n| decode_backends(d, n));

    let balance = match get(entries, "balance") {
        Some(e) => decode_tcp_balance(d, &e.value),
        None => Some(Balance::RoundRobin),
    };
    let health = match get(entries, "health") {
        Some(e) => decode_health(d, &e.value, true),
        None => Some(default_tcp_health()),
    };
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_tcp_timeouts(d, &e.value),
        None => Some(default_tcp_timeouts()),
    };
    let backend_tls = match get(entries, "backend_tls") {
        Some(e) => decode_backend_tls(d, &e.value),
        None => Some(BackendTls::default()),
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let tcp_request = match get(entries, "tcp_request") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let accept_proxy = match get(entries, "accept_proxy") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let send_proxy = match get(entries, "send_proxy") {
        Some(e) => typed(d, &e.value, value::parse_proxy_protocol),
        None => Some(ProxyProtocol::Off),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => plain_typed(
            d,
            &e.value,
            "ожидалось целое число",
            value::parse_max_connections,
        ),
        None => Some(100_000),
    };
    let retries = match get(entries, "retries") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_retries),
        None => Some(3),
    };

    let server = decode_server(d, entries)?;
    let (addr, listen_opts, listen_pos) = listen?;
    Some((
        TcpListener {
            listen: addr,
            listen_opts,
            server_keepalive: server.keepalive,
            server_nolinger: server.nolinger,
            source: server.source,
            server_tfo: server.tfo,
            backends: backends?,
            balance: balance?,
            health: health?,
            timeouts: timeouts?,
            backend_tls: backend_tls?,
            acls: acls?,
            tcp_request: tcp_request?,
            accept_proxy: accept_proxy?,
            send_proxy: send_proxy?,
            max_connections: max_connections?,
            retries: retries?,
        },
        listen_pos,
    ))
}

/// Для TCP допустимы не все алгоритмы: нет HTTP-признаков `uri` и `header:<имя>`.
fn decode_tcp_balance(d: &mut Diags, node: &Node) -> Option<Balance> {
    let t = text(d, node)?;
    let b = report(d, node.pos, value::parse_balance(t))?;
    match b {
        Balance::Uri(_) | Balance::Header(_) | Balance::HeaderDomain(_) | Balance::UrlParam(_) => {
            d.err(
                node.pos,
                format!("балансировка \"{t}\" недопустима для tcp"),
                None,
            );
            None
        }
        other => Some(other),
    }
}

// ---------------------------------------------------------------------------
// HTTP: errorfile / errorloc / errorfiles, unique_id, captures, options
// ---------------------------------------------------------------------------

const ERRORLOC_KEYS: &[&str] = &["loc", "code"];
const UNIQUE_ID_KEYS: &[&str] = &["format", "header"];
const CAPTURES_KEYS: &[&str] = &["request", "response"];
const CAPTURE_KEYS: &[&str] = &["header", "len"];
const SITE_OPTIONS_KEYS: &[&str] =
    &["connection", "dontlog_normal", "originalto", "send_name_header", "restrict_req_hdr_names"];

/// Largest `len` of one capture (bytes). Bounds what a request can make the log keep.
pub const CAPTURE_MAX_LEN: u64 = 4096;
/// Most captures per direction.
pub const CAPTURE_MAX_COUNT: usize = 16;

/// Текст без управляющих символов (для значений, которые уйдут в заголовок или журнал).
fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Имя HTTP-заголовка (токен): буквы, цифры, `-` и `_`.
fn valid_header_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn codes_list() -> String {
    ERROR_CODES.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// `http_errors: { <имя>: { <код>: <файл> | { loc, code } } }`.
fn decode_http_errors(d: &mut Diags, node: &Node) -> Vec<HttpErrors> {
    let Some(entries) = block(d, node) else {
        return Vec::new();
    };
    let mut out: Vec<HttpErrors> = Vec::new();
    for entry in entries {
        if !valid_ident(&entry.key) {
            d.err(
                entry.key_pos,
                format!("неверное имя секции \"{}\"", entry.key),
                Some("допустимы буквы, цифры, '_', '-' и '.'".into()),
            );
            continue;
        }
        if out.iter().any(|s| s.name == entry.key) {
            d.err(entry.key_pos, format!("секция \"{}\" уже объявлена", entry.key), None);
            continue;
        }
        let Some(items) = decode_error_entries(d, &entry.value) else {
            continue;
        };
        out.push(HttpErrors {
            name: entry.key.clone(),
            entries: items,
            file: d.file().to_string(),
            line: entry.key_pos.line,
        });
    }
    out
}

/// Страницы ошибок одного блока: `{ <код>: <файл> | { loc: <url>, code: 302|303 } }`.
/// Повтор кода в блоке: побеждает последний (как у HAProxy).
fn decode_error_entries(d: &mut Diags, node: &Node) -> Option<Vec<ErrorEntry>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let code = match e.key.parse::<u16>() {
            Ok(c) if ERROR_CODES.contains(&c) => c,
            _ => {
                d.err(
                    e.key_pos,
                    format!("статус \"{}\" не поддерживается", e.key),
                    Some(format!("поддерживаются: {}", codes_list())),
                );
                continue;
            }
        };
        let action = match &e.value.kind {
            Kind::Map(_) => decode_errorloc(d, &e.value).map(|(url, code)| ErrorAction::Loc { url, code }),
            _ => path_text(d, &e.value).map(ErrorAction::File),
        };
        if let Some(action) = action {
            out.push(ErrorEntry { code, action });
        }
    }
    Some(out)
}

/// `{ loc: <url>, code: 302 | 303 }`: `errorloc` (302) и `errorloc303`.
fn decode_errorloc(d: &mut Diags, node: &Node) -> Option<(String, u16)> {
    let entries = fields(d, node, ERRORLOC_KEYS)?;
    let loc = required(d, entries, node.pos, "loc")?;
    let url = text(d, loc)?;
    if url.is_empty() || has_ctl(url) {
        d.err(loc.pos, "адрес перенаправления пуст или содержит управляющие символы", None);
        return None;
    }
    let code = match get(entries, "code") {
        None => 302,
        Some(e) => match text(d, &e.value)? {
            "302" => 302,
            "303" => 303,
            _ => {
                d.err(e.value.pos, "код перенаправления: 302 или 303", None);
                return None;
            }
        },
    };
    Some((url.to_string(), code))
}

/// `unique_id: { format, header }`.
fn decode_unique_id(d: &mut Diags, node: &Node) -> Option<UniqueId> {
    let entries = fields(d, node, UNIQUE_ID_KEYS)?;
    let fmt = required(d, entries, node.pos, "format")?;
    let format = text(d, fmt)?;
    if format.is_empty() || has_ctl(format) {
        d.err(fmt.pos, "формат пуст или содержит управляющие символы", None);
        return None;
    }
    let header = match get(entries, "header") {
        None => None,
        Some(e) => {
            let h = text(d, &e.value)?;
            if !valid_header_name(h) {
                d.err(e.value.pos, format!("неверное имя заголовка \"{h}\""), None);
                return None;
            }
            Some(h.to_string())
        }
    };
    Some(UniqueId { format: format.to_string(), header })
}

/// `captures: { request: [ { header, len } ], response: [...] }`.
fn decode_captures(d: &mut Diags, node: &Node) -> Option<Captures> {
    let entries = fields(d, node, CAPTURES_KEYS)?;
    let request = match get(entries, "request") {
        Some(e) => decode_capture_list(d, &e.value)?,
        None => Vec::new(),
    };
    let response = match get(entries, "response") {
        Some(e) => decode_capture_list(d, &e.value)?,
        None => Vec::new(),
    };
    Some(Captures { request, response })
}

fn decode_capture_list(d: &mut Diags, node: &Node) -> Option<Vec<CaptureSpec>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, Some("каждый захват — блок вида { header: x-id, len: 16 }".into()));
            return None;
        }
    };
    if items.len() > CAPTURE_MAX_COUNT {
        d.err(node.pos, format!("захватов больше {CAPTURE_MAX_COUNT}"), None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let Some(entries) = fields(d, item, CAPTURE_KEYS) else {
            continue;
        };
        // With a header: a header capture. Without: a declared slot (`declare capture`).
        let header = match get(entries, "header") {
            None => None,
            Some(h) => {
                let Some(header) = text(d, &h.value) else {
                    continue;
                };
                if !valid_header_name(header) {
                    d.err(h.value.pos, format!("неверное имя заголовка \"{header}\""), None);
                    continue;
                }
                Some(header.to_ascii_lowercase())
            }
        };
        let Some(l) = required(d, entries, item.pos, "len") else {
            continue;
        };
        let Some(len) = plain_typed(d, l, "ожидалось целое число", parse_count) else {
            continue;
        };
        if len == 0 || len > CAPTURE_MAX_LEN {
            d.err(l.pos, format!("len должен быть от 1 до {CAPTURE_MAX_LEN}"), None);
            continue;
        }
        out.push(CaptureSpec { header, len: len as usize });
    }
    Some(out)
}

/// `options: { connection, dontlognull, dontlog_normal, originalto, send_name_header,
/// restrict_req_hdr_names }`.
fn decode_site_options(d: &mut Diags, node: &Node) -> Option<SiteOptions> {
    let entries = fields(d, node, SITE_OPTIONS_KEYS)?;
    let mut o = SiteOptions::default();
    let mut ok = true;
    if let Some(e) = get(entries, "connection") {
        let conn = match text(d, &e.value) {
            Some("keep-alive") => Some(ConnMode::KeepAlive),
            Some("close") => Some(ConnMode::Close),
            Some("server-close") => Some(ConnMode::ServerClose),
            Some(other) => {
                d.err(
                    e.value.pos,
                    format!("connection \"{other}\" неизвестен"),
                    Some("keep-alive, close или server-close".into()),
                );
                None
            }
            None => None,
        };
        match conn {
            Some(c) => o.connection = c,
            None => ok = false,
        }
    }
    for (key, slot) in [
        ("dontlog_normal", &mut o.dontlog_normal),
        ("originalto", &mut o.originalto),
    ] {
        if let Some(e) = get(entries, key) {
            match bool_value(d, &e.value) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "send_name_header") {
        match text(d, &e.value) {
            Some(h) if valid_header_name(h) => o.send_name_header = Some(h.to_string()),
            Some(h) => {
                d.err(e.value.pos, format!("неверное имя заголовка \"{h}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "restrict_req_hdr_names") {
        match text(d, &e.value) {
            Some("preserve") => o.restrict_req_hdr_names = RestrictHdrNames::Preserve,
            Some("delete") => o.restrict_req_hdr_names = RestrictHdrNames::Delete,
            Some("reject") => o.restrict_req_hdr_names = RestrictHdrNames::Reject,
            Some(other) => {
                d.err(
                    e.value.pos,
                    format!("restrict_req_hdr_names \"{other}\" неизвестен"),
                    Some("preserve, delete или reject".into()),
                );
                ok = false;
            }
            None => ok = false,
        }
    }
    ok.then_some(o)
}
