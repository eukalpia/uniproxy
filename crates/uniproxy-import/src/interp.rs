//! Интерпретация директив одной секции (с унаследованными строками из `defaults`).
//!
//! Здесь каждая директива либо учитывается (поля структуры `Proxy`), либо даёт предупреждение
//! (не переносится, но безопасно), либо ошибку (поддержка отсутствует, и без неё нарушится
//! безопасность или маршрутизация). Неизвестная директива — ошибка.
//! Правила для ACL и условий разбираются позже, в `cond.rs`, когда известны все ACL секции.

use crate::diag::Diags;
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use crate::time;
use std::collections::HashMap;
use std::path::Path;
use uniproxy_config::model::{Address, Balance, ProxyProtocol};
use uniproxy_config::value::parse_address;

/// Контекст разбора: накопитель диагностик и каталог для map-файлов.
pub struct Ctx<'a> {
    pub diags: &'a mut Diags,
    pub base_dir: Option<&'a Path>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tcp,
    Http,
}

#[derive(Debug, Clone)]
pub struct Bind {
    pub addr: Address,
    pub ssl: bool,
    pub crt: Option<String>,
    pub accept_proxy: bool,
    pub line: usize,
}

/// Параметры сервера. Значения из `default-server` перекрываются параметрами строки `server`.
#[derive(Debug, Clone, Default)]
pub struct ServerParams {
    pub check: Option<bool>,
    /// `inter`, миллисекунды.
    pub inter: Option<u64>,
    pub fall: Option<u32>,
    pub rise: Option<u32>,
    pub weight: Option<u32>,
    pub backup: Option<bool>,
    pub send_proxy: Option<ProxyProtocol>,
    pub disabled: Option<bool>,
    pub port: Option<u16>,
    /// `maxconn` сервера.
    pub maxconn: Option<u32>,
    /// `ssl`: TLS к серверу.
    pub ssl: Option<bool>,
    /// `slowstart`, миллисекунды.
    pub slowstart: Option<u64>,
    /// `verify none|required`.
    pub verify: Option<bool>,
    pub ca_file: Option<String>,
    /// `sni str(<имя>)` — только постоянное имя.
    pub sni: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Server {
    pub name: String,
    /// `None`, если адрес не разобран (ошибка уже выдана).
    pub addr: Option<Address>,
    pub params: ServerParams,
    pub line: usize,
}

/// Проверка здоровья: HTTP (`option httpchk`) или TCP (`option tcp-check` / голый `check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Http {
        method: Option<String>,
        uri: Option<String>,
        line: usize,
    },
    Tcp {
        line: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackKey {
    Src,
    Header(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    pub key: TrackKey,
    pub table: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickTable {
    pub ttype: String,
    pub store: Vec<String>,
    pub line: usize,
}

/// Условие правила до разбора ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondSrc {
    Always,
    /// Слова после `if`. ACL и `{ ... }` разбираются в `cond.rs`.
    Words(Vec<Word>, usize),
    /// Уже разобранное условие (map-файлы): OR по AND-наборам примитивов.
    Prims(Vec<Vec<crate::cond::Prim>>, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseRule {
    pub backend: String,
    pub cond: CondSrc,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclDef {
    pub name: String,
    /// Слова после имени: критерий, флаги, шаблоны.
    pub words: Vec<Word>,
    /// Исходный текст после имени, как в haproxy.cfg (для переноса в `acls`).
    pub body: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAction {
    /// `redirect location` с абсолютным адресом: нативный маршрут. `text` — исходный текст правила,
    /// он нужен, если условие не переводится нативно и правило уходит в `http_request` как есть.
    Redirect {
        to: String,
        code: u16,
        text: String,
    },
    SetHeader {
        name: String,
        value: String,
    },
    DelHeader {
        name: String,
    },
    /// `deny`: при условии `sc_http_req_rate` — лимит частоты, иначе переносится как есть.
    Deny {
        text: String,
    },
    /// Правило, которое переносится в `http_request` (`response: false`) или `http_response`
    /// (`response: true`) без изменений. `text` — исходный текст без ключевого слова.
    Verbatim {
        response: bool,
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRule {
    /// Текст после `tcp-request`, как в haproxy.cfg.
    pub text: String,
    pub inherited: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRef {
    pub name: String,
    /// `cache-store` (ответ), иначе `cache-use` (запрос).
    pub store: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRule {
    /// `true`, если правило из фронтенда (до выбора бэкенда), иначе из бэкенда.
    pub frontend: bool,
    /// Правило унаследовано из `defaults`, а не написано в секции.
    pub inherited: bool,
    pub action: HttpAction,
    pub cond: CondSrc,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Proxy {
    pub kind: Kind,
    pub name: Option<String>,
    pub line: usize,
    pub mode: Mode,
    pub binds: Vec<Bind>,
    pub servers: Vec<Server>,
    pub default_server: ServerParams,
    pub default_backend: Option<(String, usize)>,
    pub uses: Vec<UseRule>,
    pub acls: Vec<AclDef>,
    /// Все правила http-request/http-response в порядке объявления (нативные и как есть).
    pub http_rules: Vec<HttpRule>,
    /// `tcp-request` в порядке объявления (только фронтенды).
    pub tcp_rules: Vec<TcpRule>,
    /// `cache-use` / `cache-store`: ссылки на секции `cache`.
    pub cache_refs: Vec<CacheRef>,
    /// `compression algo ...` (имена как в haproxy.cfg, `identity` тоже здесь) и его строка.
    pub compress_algos: Option<(Vec<String>, usize)>,
    /// `compression type ...` и его строка.
    pub compress_types: Option<(Vec<String>, usize)>,
    pub balance: Option<(Balance, usize)>,
    pub check: Option<Check>,
    /// Таймауты в миллисекундах: ключ — имя директивы (`connect`, `server`, ...), значение и строка.
    pub timeouts: HashMap<String, (u64, usize)>,
    pub maxconn: Option<(u64, usize)>,
    pub retries: Option<(u64, usize)>,
    pub stick_tables: Vec<StickTable>,
    pub track_sc0: Option<Track>,
    /// Секция помечена `disabled`: её не переносим.
    pub disabled: Option<usize>,
}

impl Proxy {
    fn new(kind: Kind, name: Option<String>, line: usize) -> Self {
        Proxy {
            kind,
            name,
            line,
            mode: Mode::Tcp,
            binds: Vec::new(),
            servers: Vec::new(),
            default_server: ServerParams::default(),
            default_backend: None,
            uses: Vec::new(),
            acls: Vec::new(),
            http_rules: Vec::new(),
            tcp_rules: Vec::new(),
            cache_refs: Vec::new(),
            compress_algos: None,
            compress_types: None,
            balance: None,
            check: None,
            timeouts: HashMap::new(),
            maxconn: None,
            retries: None,
            stick_tables: Vec::new(),
            track_sc0: None,
            disabled: None,
        }
    }

    pub fn is_frontend(&self) -> bool {
        matches!(self.kind, Kind::Frontend | Kind::Listen)
    }

    pub fn is_backend(&self) -> bool {
        matches!(self.kind, Kind::Backend | Kind::Listen)
    }

    fn kind_name(&self) -> &'static str {
        match self.kind {
            Kind::Global => "global",
            Kind::Defaults => "defaults",
            Kind::Frontend => "frontend",
            Kind::Backend => "backend",
            Kind::Listen => "listen",
            Kind::Userlist => "userlist",
            Kind::Cache => "cache",
        }
    }
}

/// Разбирает секцию: `header` — её строка и имя, `body` — унаследованные и собственные директивы.
///
/// `body[..own_from]` — унаследованные из `defaults` строки, `body[own_from..]` — собственные.
/// Унаследованная директива, неприменимая к типу секции, молча игнорируется, как в HAProxy;
/// собственная — ошибка.
pub fn interpret(
    kind: Kind,
    name: Option<String>,
    line: usize,
    body: &[&Directive],
    own_from: usize,
    cx: &mut Ctx<'_>,
) -> Proxy {
    let mut p = Proxy::new(kind, name, line);
    for (i, d) in body.iter().enumerate() {
        apply(&mut p, d, cx, i < own_from);
    }
    p
}

/// Возвращает `true`, если директива не допускается в секции данного типа. Для собственной
/// директивы выдаётся ошибка; унаследованная молча пропускается.
fn wrong_section(
    p: &Proxy,
    d: &Directive,
    cx: &mut Ctx<'_>,
    inherited: bool,
    allowed: &[Kind],
) -> bool {
    if allowed.contains(&p.kind) {
        return false;
    }
    if inherited {
        return true;
    }
    cx.diags.error(
        d.line,
        format!(
            "директива \"{}\" не допускается в секции {}",
            d.words[0].text,
            p.kind_name()
        ),
    );
    true
}

const FRONT: &[Kind] = &[Kind::Frontend, Kind::Listen];
const BACK: &[Kind] = &[Kind::Backend, Kind::Listen];

/// Директивы, которые не переносятся, но не меняют, какие запросы получают ответ.
const IGNORED_PROXY: &[&str] = &[
    "log",
    "log-format",
    "log-tag",
    "log-format-sd",
    "errorfile",
    "errorfiles",
    "stats",
    "hash-type",
    "capture",
    "declare",
    "description",
    "id",
    "unique-id-format",
    "unique-id-header",
    "http-reuse",
    "load-server-state-from-file",
    "bind-process",
    "email-alert",
    "max-keep-alive-queue",
    "clitcpka-cnt",
    "clitcpka-idle",
    "clitcpka-intvl",
    "srvtcpka-cnt",
    "srvtcpka-idle",
    "srvtcpka-intvl",
    "enabled",
    "fullconn",
];

/// Директивы, которые ломают поведение, если их молча убрать: это ошибки, а не предупреждения.
const REFUSED_PROXY: &[(&str, &str)] = &[
    ("tcp-response", "правила tcp-response не переносятся"),
    (
        "use-server",
        "use-server не переносится: выбор сервера задан явно",
    ),
    (
        "cookie",
        "cookie-персистентность не переносится: UniProxy не ставит и не читает cookie",
    ),
    (
        "stick",
        "stick-правила не переносятся: привязка клиента к серверу",
    ),
    (
        "persist",
        "persist не переносится: привязка клиента к серверу",
    ),
    (
        "dispatch",
        "dispatch не переносится: выбор сервера по правилам",
    ),
    ("source", "source не переносится: исходящий адрес бэкенда"),
    (
        "monitor-uri",
        "monitor-uri не переносится: ответ на проверку задаётся в HAProxy",
    ),
    ("monitor", "monitor не переносится"),
    (
        "redirect",
        "устаревшая форма redirect не переносится: используйте http-request redirect",
    ),
    ("filter", "фильтры (filter) не переносятся"),
    ("errorloc", "errorloc не переносится: подмена ответов"),
    ("errorloc302", "errorloc302 не переносится: подмена ответов"),
    ("errorloc303", "errorloc303 не переносится: подмена ответов"),
    ("http-after-response", "http-after-response не переносится"),
    ("http-error", "http-error не переносится: подмена ответов"),
    (
        "block",
        "устаревшее block не переносится: блокировка запросов",
    ),
    (
        "reqdeny",
        "устаревшее reqdeny не переносится: блокировка запросов",
    ),
    (
        "reqallow",
        "устаревшее reqallow не переносится: решение о доступе",
    ),
    ("reqpass", "устаревшее reqpass не переносится"),
    (
        "reqrep",
        "устаревшее reqrep не переносится: переписывание запросов",
    ),
    (
        "reqirep",
        "устаревшее reqirep не переносится: переписывание запросов",
    ),
    (
        "rspadd",
        "устаревшее rspadd не переносится: заголовки ответа",
    ),
    (
        "rspdel",
        "устаревшее rspdel не переносится: заголовки ответа",
    ),
    (
        "rsprep",
        "устаревшее rsprep не переносится: заголовки ответа",
    ),
    (
        "contimeout",
        "устаревшее contimeout: используйте timeout connect",
    ),
    (
        "clitimeout",
        "устаревшее clitimeout: используйте timeout client",
    ),
    (
        "srvtimeout",
        "устаревшее srvtimeout: используйте timeout server",
    ),
    ("appsession", "appsession не переносится: привязка сессий"),
    (
        "server-template",
        "server-template не переносится: динамические серверы",
    ),
    (
        "http-send-name-header",
        "http-send-name-header не переносится",
    ),
];

fn apply(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;

    if let Some((_, why)) = REFUSED_PROXY.iter().find(|(name, _)| *name == kw) {
        cx.diags.error(line, format!("{kw}: {why}"));
        return;
    }
    if IGNORED_PROXY.contains(&kw) {
        cx.diags.warn(
            line,
            format!("директива \"{kw}\" не переносится: на поведение маршрутов не влияет"),
        );
        return;
    }

    match kw {
        "mode" => set_mode(p, args, d, cx),
        "bind" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                bind(p, args, line, cx);
            }
        }
        "server" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                server(p, args, line, cx);
            }
        }
        "default-server" => {
            if !wrong_section(
                p,
                d,
                cx,
                inherited,
                &[Kind::Defaults, Kind::Backend, Kind::Listen],
            ) {
                let mut params = p.default_server.clone();
                server_params(&mut params, args, line, cx);
                p.default_server = params;
            }
        }
        "balance" => {
            if !wrong_section(
                p,
                d,
                cx,
                inherited,
                &[Kind::Defaults, Kind::Backend, Kind::Listen],
            ) && let Some(b) = parse_balance(args, line, cx)
            {
                p.balance = Some((b, line));
            }
        }
        "default_backend" => {
            if !wrong_section(
                p,
                d,
                cx,
                inherited,
                &[Kind::Defaults, Kind::Frontend, Kind::Listen],
            ) {
                match args {
                    [name] => p.default_backend = Some((name.text.clone(), line)),
                    _ => cx
                        .diags
                        .error(line, "default_backend принимает ровно одно имя бэкенда"),
                }
            }
        }
        "use_backend" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                use_backend(p, args, line, cx);
            }
        }
        "acl" => match args {
            [name, rest @ ..] if !rest.is_empty() => p.acls.push(AclDef {
                name: name.text.clone(),
                words: rest.to_vec(),
                body: d.tail(2).to_string(),
                line,
            }),
            _ => cx.diags.error(line, "acl: нужны имя и критерий"),
        },
        "http-request" => http_request(p, d, cx, inherited),
        "http-response" => http_response(p, d, cx, inherited),
        "tcp-request" => tcp_request(p, d, cx, inherited),
        "compression" => compression(p, args, line, cx),
        "stick-table" => {
            if !wrong_section(
                p,
                d,
                cx,
                inherited,
                &[Kind::Frontend, Kind::Listen, Kind::Backend],
            ) {
                stick_table(p, args, line, cx);
            }
        }
        "timeout" => timeout(p, args, line, cx),
        "maxconn" => {
            if let Some(n) = one_number(args, line, "maxconn", cx) {
                p.maxconn = Some((n, line));
            }
        }
        "retries" => {
            if let Some(n) = one_number(args, line, "retries", cx) {
                p.retries = Some((n, line));
            }
        }
        "disabled" => p.disabled = Some(line),
        "option" => option(p, args, line, cx, inherited),
        "no" => match args {
            [o, rest @ ..] if o.is("option") => no_option(p, rest, line, cx),
            _ => cx.diags.warn(
                line,
                "директива с \"no\" не переносится: на поведение маршрутов не влияет",
            ),
        },
        "http-check" => http_check(p, args, line, cx),
        "tcp-check" => tcp_check(p, args, line, cx),
        _ => cx
            .diags
            .error(line, format!("неизвестная директива \"{kw}\"")),
    }
}

fn set_mode(p: &mut Proxy, args: &[Word], d: &Directive, cx: &mut Ctx<'_>) {
    match args {
        [m] if m.is("tcp") => p.mode = Mode::Tcp,
        [m] if m.is("http") => p.mode = Mode::Http,
        [m] => cx.diags.error(
            d.line,
            format!("режим \"{}\" не поддерживается: нужен tcp или http", m.text),
        ),
        _ => cx.diags.error(d.line, "mode принимает ровно один аргумент"),
    }
}

fn one_number(args: &[Word], line: usize, name: &str, cx: &mut Ctx<'_>) -> Option<u64> {
    match args {
        [n] => match n.text.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                cx.diags.error(
                    line,
                    format!("{name}: ожидалось целое число, получено \"{}\"", n.text),
                );
                None
            }
        },
        _ => {
            cx.diags
                .error(line, format!("{name} принимает ровно одно число"));
            None
        }
    }
}

/// `bind ADDR[,ADDR...] [параметры]`.
fn bind(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(first) = args.first() else {
        cx.diags.error(line, "bind: нужен адрес");
        return;
    };
    let mut addrs = Vec::new();
    for part in first.text.split(',') {
        let text = match part.strip_prefix("*:") {
            Some(rest) => format!(":{rest}"),
            None => part.to_string(),
        };
        match parse_address(&text) {
            Ok(addr) => addrs.push(addr),
            Err(e) => {
                cx.diags.error(
                    line,
                    format!("bind: адрес \"{part}\" не поддерживается: {}", e.message),
                );
                return;
            }
        }
    }

    let mut ssl = false;
    let mut crt: Option<String> = None;
    let mut accept_proxy = false;
    let mut i = 1;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        match opt {
            "ssl" => ssl = true,
            "crt" => {
                let Some(path) = args.get(i) else {
                    cx.diags.error(line, "bind: crt требует путь к файлу");
                    return;
                };
                i += 1;
                if crt.is_some() {
                    cx.diags.error(line, "bind: несколько crt не переносятся: UniProxy берёт один сертификат на фронтенд");
                    return;
                }
                if path.text.ends_with('/') {
                    cx.diags
                        .error(line, "bind: каталог сертификатов (crt DIR) не переносится");
                    return;
                }
                crt = Some(path.text.clone());
                ssl = true;
            }
            "accept-proxy" => accept_proxy = true,
            "verify" | "ca-file" | "crl-file" | "crt-list" | "client-sigalgs" => {
                cx.diags.error(
                    line,
                    format!("bind: параметр \"{opt}\" задаёт проверку клиентских сертификатов, это не переносится"),
                );
                return;
            }
            "name" | "user" | "group" | "mode" | "process" | "thread" | "interface"
            | "namespace" | "backlog" | "mss" | "nice" | "proto" | "id" | "npn" | "ecdhe" => {
                i += 1;
                cx.diags.warn(
                    line,
                    format!(
                        "bind: параметр \"{opt}\" не переносится: на поведение маршрутов не влияет"
                    ),
                );
            }
            "alpn" | "ciphers" | "ciphersuites" | "ssl-min-ver" | "ssl-max-ver" => {
                i += 1;
                cx.diags.warn(line, format!("bind: параметр \"{opt}\" не переносится: TLS-настройки UniProxy заданы его умолчаниями"));
            }
            "tfo"
            | "defer-accept"
            | "transparent"
            | "v4v6"
            | "v6only"
            | "mptcp"
            | "allow-0rtt"
            | "strict-sni"
            | "prefer-client-ciphers"
            | "no-tls-tickets"
            | "no-sslv3"
            | "no-tlsv10"
            | "no-tlsv11"
            | "no-tlsv12"
            | "no-tlsv13" => {
                cx.diags
                    .warn(line, format!("bind: параметр \"{opt}\" не переносится"));
            }
            other => {
                cx.diags
                    .error(line, format!("bind: неизвестный параметр \"{other}\""));
                return;
            }
        }
    }

    if ssl && crt.is_none() {
        cx.diags
            .error(line, "bind: ssl без crt: сертификат не указан");
        return;
    }
    for addr in addrs {
        p.binds.push(Bind {
            addr,
            ssl,
            crt: crt.clone(),
            accept_proxy,
            line,
        });
    }
}

/// `server NAME ADDR [параметры]`.
fn server(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let (Some(name), Some(addr_word)) = (args.first(), args.get(1)) else {
        cx.diags.error(line, "server: нужны имя и адрес");
        return;
    };
    let mut params = p.default_server.clone();
    server_params(&mut params, &args[2..], line, cx);
    let addr = resolve_server_addr(&addr_word.text, params.port, line, cx);
    if addr.is_some() && params.disabled == Some(true) {
        cx.diags.warn(
            line,
            format!("сервер \"{}\" отключён (disabled): пропущен", name.text),
        );
    }
    p.servers.push(Server {
        name: name.text.clone(),
        addr,
        params,
        line,
    });
}

fn resolve_server_addr(
    text: &str,
    port: Option<u16>,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<Address> {
    if let Some(path) = text.strip_prefix("unix@") {
        if path.starts_with('/') {
            return Some(Address::Unix(path.into()));
        }
        cx.diags
            .error(line, format!("server: адрес \"{text}\" не поддерживается"));
        return None;
    }
    let has_port = if text.starts_with('[') {
        text.contains("]:")
    } else {
        text.contains(':')
    };
    let full = match (has_port, port) {
        (true, _) => text.to_string(),
        (false, Some(p)) => format!("{text}:{p}"),
        (false, None) => {
            cx.diags.error(
                line,
                format!("server: у адреса \"{text}\" нет порта: укажите host:port"),
            );
            return None;
        }
    };
    match parse_address(&full) {
        Ok(Address::Any { .. }) => {
            cx.diags.error(
                line,
                format!("server: \":порт\" не подходит для сервера, нужен хост: \"{text}\""),
            );
            None
        }
        Ok(addr) => Some(addr),
        Err(e) => {
            cx.diags.error(
                line,
                format!("server: адрес \"{text}\" не разобран: {}", e.message),
            );
            None
        }
    }
}

/// Разбирает параметры сервера (из `server` или `default-server`) в `params`.
fn server_params(params: &mut ServerParams, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        let value = |i: &mut usize| -> Option<String> {
            let v = args.get(*i).map(|w| w.text.clone());
            *i += 1;
            v
        };
        match opt {
            "check" => params.check = Some(true),
            "no-check" => params.check = Some(false),
            "inter" => match value(&mut i).map(|v| time::parse_ms(&v)) {
                Some(Ok(ms)) => params.inter = Some(ms),
                Some(Err(e)) => {
                    cx.diags.error(line, format!("inter: {e}"));
                }
                None => {
                    cx.diags.error(line, "inter: нужна длительность");
                }
            },
            "fall" | "rise" | "weight" | "port" => {
                let Some(v) = value(&mut i) else {
                    cx.diags.error(line, format!("{opt}: нужно число"));
                    continue;
                };
                match opt {
                    "fall" | "rise" => match v.parse::<u32>() {
                        Ok(n) if n >= 1 => {
                            if opt == "fall" {
                                params.fall = Some(n);
                            } else {
                                params.rise = Some(n);
                            }
                        }
                        _ => {
                            cx.diags.error(
                                line,
                                format!("{opt}: ожидалось число не меньше 1, получено \"{v}\""),
                            );
                        }
                    },
                    "weight" => match v.parse::<u32>() {
                        Ok(n) => params.weight = Some(n),
                        Err(_) => {
                            cx.diags
                                .error(line, format!("weight: ожидалось число, получено \"{v}\""));
                        }
                    },
                    _ => match v.parse::<u16>() {
                        Ok(n) if n >= 1 => params.port = Some(n),
                        _ => {
                            cx.diags.error(line, format!("port: неверный порт \"{v}\""));
                        }
                    },
                }
            }
            "backup" => params.backup = Some(true),
            "send-proxy" => params.send_proxy = Some(ProxyProtocol::V1),
            "send-proxy-v2" => params.send_proxy = Some(ProxyProtocol::V2),
            "disabled" => params.disabled = Some(true),
            "enabled" => params.disabled = Some(false),
            "maxconn" => {
                match value(&mut i).map(|w| w.parse::<u32>()) {
                    Some(Ok(0)) => {} // 0 = no limit in HAProxy
                    Some(Ok(n)) if n <= 10_000_000 => params.maxconn = Some(n),
                    _ => cx
                        .diags
                        .error(line, "server: maxconn должен быть числом от 0 до 10000000"),
                }
            }
            "slowstart" => match value(&mut i).as_deref().map(time::parse_ms) {
                Some(Ok(ms)) => params.slowstart = Some(ms),
                _ => cx.diags.error(line, "server: slowstart: неверное время"),
            },
            "fastinter" | "downinter" | "minconn" | "id" | "on-marked-down"
            | "on-marked-up" | "init-state" | "agent-port" => {
                i += 1;
                cx.diags
                    .warn(line, format!("server: параметр \"{opt}\" не переносится"));
            }
            "ssl" => params.ssl = Some(true),
            "no-ssl" => params.ssl = Some(false),
            "check-ssl" => {} // our checks use the server's TLS when it has one
            "verify" => match value(&mut i).as_deref() {
                Some("none") => params.verify = Some(false),
                Some("required") => params.verify = Some(true),
                _ => cx
                    .diags
                    .error(line, "server: verify должен быть none или required"),
            },
            "ca-file" => {
                match value(&mut i) {
                    Some(w) if w == "@system-ca" => {} // our default roots
                    Some(w) => params.ca_file = Some(w),
                    None => cx.diags.error(line, "server: ca-file без пути"),
                }
            }
            "sni" => {
                let v = value(&mut i).unwrap_or_default();
                let v = v.as_str();
                match v.strip_prefix("str(").and_then(|r| r.strip_suffix(')')) {
                    Some(name) => params.sni = Some(name.to_string()),
                    None => cx.diags.error(line, format!("server: sni \"{v}\" не переносится: только sni str(<имя>); имя из адреса используется и так")),
                }
            }
            "crt" | "check-sni" | "ciphers" => {
                let _ = value(&mut i);
                cx.diags.error(
                    line,
                    format!("server: параметр \"{opt}\" (TLS к бэкенду) не переносится: клиентские сертификаты и шифры бэкендов пока не настраиваются"),
                );
            }
            "send-proxy-v2-ssl" | "send-proxy-v2-ssl-cn" => {
                cx.diags
                    .error(line, format!("server: параметр \"{opt}\" не переносится"));
            }
            "cookie" | "track" | "resolvers" | "init-addr" | "source" | "redir" | "addr"
            | "check-port" | "agent-check" | "observe" | "error-limit" | "socks4" => {
                if matches!(
                    opt,
                    "cookie"
                        | "track"
                        | "resolvers"
                        | "init-addr"
                        | "redir"
                        | "source"
                        | "addr"
                        | "check-port"
                        | "agent-check"
                        | "observe"
                        | "error-limit"
                        | "socks4"
                ) {
                    i += 1;
                }
                cx.diags
                    .error(line, format!("server: параметр \"{opt}\" не переносится"));
            }
            other => {
                cx.diags
                    .error(line, format!("server: неизвестный параметр \"{other}\""));
            }
        }
    }
}

fn parse_balance(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<Balance> {
    let Some(algo) = args.first() else {
        cx.diags.error(line, "balance: нужен алгоритм");
        return None;
    };
    let extra = args.len() > 1;
    let text = algo.text.as_str();
    let plain = match text {
        "roundrobin" => Some(Balance::RoundRobin),
        "leastconn" => Some(Balance::LeastConn),
        "first" => Some(Balance::First),
        "source" => Some(Balance::Source),
        "random" => Some(Balance::Random),
        "uri" => Some(Balance::Uri(Default::default())),
        _ => None,
    };
    if let Some(b) = plain {
        if extra {
            cx.diags.error(
                line,
                format!("balance {text}: аргументы алгоритма не переносятся"),
            );
            return None;
        }
        return Some(b);
    }
    match text {
        _ if text.starts_with("hdr(") => {
            let name = text.strip_prefix("hdr(").and_then(|r| r.strip_suffix(')'));
            match name {
                Some(name) if !extra => Some(Balance::Header(name.to_ascii_lowercase())),
                _ => {
                    cx.diags.error(line, format!("balance {text}: аргументы алгоритма не переносятся или имя задано неверно"));
                    None
                }
            }
        }
        _ => {
            cx.diags.error(
                line,
                format!("balance {text}: алгоритм не переносится; поддерживаются roundrobin, leastconn, first, source, random, uri, hdr(имя)"),
            );
            None
        }
    }
}

/// `use_backend NAME [if COND]` или `use_backend %[req.hdr(host),lower,map(FILE[,DEF])] `.
fn use_backend(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(target) = args.first() else {
        cx.diags.error(line, "use_backend: нужно имя бэкенда");
        return;
    };
    if target.text.starts_with("%[") {
        if args.len() > 1 {
            cx.diags
                .error(line, "use_backend с map не поддерживает условия if/unless");
            return;
        }
        map_use(p, &target.text, line, cx);
        return;
    }
    let cond = match &args[1..] {
        [] => CondSrc::Always,
        [kw, rest @ ..] if kw.is("if") && !rest.is_empty() => CondSrc::Words(rest.to_vec(), line),
        [kw, ..] if kw.is("unless") => {
            cx.diags.error(
                line,
                "unless (отрицание условия) не переносится: UniProxy не умеет «кроме»",
            );
            return;
        }
        _ => {
            cx.diags
                .error(line, "use_backend: после имени ожидается \"if COND\"");
            return;
        }
    };
    p.uses.push(UseRule {
        backend: target.text.clone(),
        cond,
        line,
    });
}

/// `%[req.hdr(host),lower,map(FILE[,DEF])]` и вариант `map_dom`. Читает файл рядом с конфигом.
fn map_use(p: &mut Proxy, expr: &str, line: usize, cx: &mut Ctx<'_>) {
    let inner = expr.strip_prefix("%[").and_then(|s| s.strip_suffix(']'));
    let parts: Vec<&str> = inner.map(|s| s.split(',').collect()).unwrap_or_default();
    let (is_dom, args) = match parts.as_slice() {
        [h, "lower", m] if matches!(*h, "req.hdr(host)" | "hdr(host)") => {
            if let Some(a) = m.strip_prefix("map(").and_then(|s| s.strip_suffix(')')) {
                (false, a)
            } else if let Some(a) = m.strip_prefix("map_dom(").and_then(|s| s.strip_suffix(')')) {
                (true, a)
            } else {
                cx.diags.error(
                    line,
                    format!("use_backend: выражение \"{expr}\" не поддерживается"),
                );
                return;
            }
        }
        _ => {
            cx.diags.error(
                line,
                format!("use_backend: выражение \"{expr}\" не поддерживается"),
            );
            return;
        }
    };
    let (file, default) = match args.split_once(',') {
        Some((f, d)) => (f, Some(d)),
        None => (args, None),
    };
    if let Some(d) = default {
        cx.diags.warn(
            line,
            format!("значение по умолчанию карты \"{d}\" не переносится: UniProxy не обслуживает неизвестные хосты"),
        );
    }
    let Some(base) = cx.base_dir else {
        cx.diags.error(
            line,
            format!("map-файл \"{file}\": каталог конфига не задан, файл не прочитан"),
        );
        return;
    };
    let path = base.join(file);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            cx.diags
                .error(line, format!("map-файл \"{file}\" не читается: {e}"));
            return;
        }
    };
    if is_dom {
        cx.diags.warn(
            line,
            "map_dom сопоставляет по доменным частям: переносится приблизительно (имя и его поддомены)",
        );
    }
    for (n, raw) in text.lines().enumerate() {
        let body = raw.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let fields: Vec<&str> = body.split_whitespace().collect();
        let [key, backend] = fields.as_slice() else {
            cx.diags.error(
                line,
                format!(
                    "map-файл \"{file}\", строка {}: ожидалось \"ключ значение\"",
                    n + 1
                ),
            );
            continue;
        };
        if key.chars().any(|c| c.is_ascii_uppercase()) {
            cx.diags.error(
                line,
                format!(
                    "map-файл \"{file}\", строка {}: ключ \"{key}\" должен быть в нижнем регистре",
                    n + 1
                ),
            );
            continue;
        }
        let dnf: Vec<Vec<crate::cond::Prim>> = if is_dom {
            vec![
                vec![crate::cond::Prim::Host((*key).to_string())],
                vec![crate::cond::Prim::Host(format!("*.{key}"))],
            ]
        } else {
            vec![vec![crate::cond::Prim::Host((*key).to_string())]]
        };
        p.uses.push(UseRule {
            backend: (*backend).to_string(),
            cond: CondSrc::Prims(dnf, line),
            line,
        });
    }
}

/// `stick-table type T size S [expire E] [store A,B] [nopurge] [len L]`.
fn stick_table(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut ttype = None;
    let mut store = Vec::new();
    let mut i = 0;
    let mut ok = true;
    while i < args.len() {
        let opt = args[i].text.as_str();
        i += 1;
        match opt {
            "type" | "size" | "expire" | "len" => {
                let Some(v) = args.get(i) else {
                    cx.diags
                        .error(line, format!("stick-table: {opt} требует значение"));
                    return;
                };
                i += 1;
                if opt == "type" {
                    ttype = Some(v.text.clone());
                }
            }
            "store" => {
                let Some(v) = args.get(i) else {
                    cx.diags.error(line, "stick-table: store требует значение");
                    return;
                };
                i += 1;
                store.extend(v.text.split(',').map(str::to_string));
            }
            "nopurge" => {}
            "peers" | "write-to" | "key" => {
                cx.diags.error(
                    line,
                    format!("stick-table: параметр \"{opt}\" не переносится"),
                );
                ok = false;
            }
            other => {
                cx.diags.error(
                    line,
                    format!("stick-table: неизвестный параметр \"{other}\""),
                );
                ok = false;
            }
        }
    }
    if !ok {
        return;
    }
    let Some(ttype) = ttype else {
        cx.diags.error(line, "stick-table: нужен type");
        return;
    };
    p.stick_tables.push(StickTable { ttype, store, line });
}

fn timeout(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [name, value] = args else {
        cx.diags.error(line, "timeout: нужны имя и значение");
        return;
    };
    let name = name.text.as_str();
    match name {
        "connect" | "client" | "server" | "http-keep-alive" | "check" | "queue" | "tarpit" => match time::parse_ms(&value.text) {
            Ok(ms) => {
                p.timeouts.insert(name.to_string(), (ms, line));
            }
            Err(e) => cx.diags.error(line, format!("timeout {name}: {e}")),
        },
        "http-request" => cx.diags.error(
            line,
            "timeout http-request не переносится: нет таймаута на приём заголовков, защита от медленных запросов была бы потеряна",
        ),
        "client-hs" | "client-fin" | "server-fin" | "tunnel" => {
            cx.diags.warn(line, format!("timeout {name} не переносится: у UniProxy нет такого таймаута"));
        }
        other => cx.diags.error(line, format!("timeout {other}: неизвестный таймаут")),
    }
}

fn option(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>, inherited: bool) {
    let Some(name) = args.first() else {
        cx.diags.error(line, "option: нужно имя опции");
        return;
    };
    let rest = &args[1..];
    match name.text.as_str() {
        "httpchk" => {
            if !p.is_backend() {
                if !inherited {
                    cx.diags.error(line, "option httpchk не допускается в секции frontend: проверки задаются в backend");
                }
                return;
            }
            match httpchk_args(rest) {
                Ok((method, uri, version_warn)) => {
                    if version_warn {
                        cx.diags.warn(
                            line,
                            "option httpchk: версия HTTP в проверке не переносится",
                        );
                    }
                    p.check = Some(Check::Http { method, uri, line });
                }
                Err(msg) => cx.diags.error(line, msg),
            }
        }
        "tcp-check" => p.check = Some(Check::Tcp { line }),
        "forwardfor" => cx.diags.warn(
            line,
            "option forwardfor не нужна: UniProxy всегда добавляет X-Forwarded-For",
        ),
        "ssl-hello-chk" | "smtpchk" | "mysql-check" | "pgsql-check" | "redis-check"
        | "ldap-check" | "ssl-hello" => {
            cx.diags.error(
                line,
                format!("option {}: тип проверки не переносится", name.text),
            );
        }
        "accept-invalid-http-request" | "accept-invalid-http-response" => cx.diags.error(
            line,
            format!(
                "option {}: ослабляет проверку HTTP, UniProxy такого не делает",
                name.text
            ),
        ),
        "redispatch" | "allbackups" => cx.diags.warn(
            line,
            format!(
                "option {} не переносится: повтор на другой сервер задаёт retries",
                name.text
            ),
        ),
        "tcpka" | "srvtcpka" | "clitcpka" => cx
            .diags
            .warn(line, format!("option {} не переносится", name.text)),
        "dontlognull"
        | "httplog"
        | "tcplog"
        | "http-keep-alive"
        | "http-server-close"
        | "httpclose"
        | "forceclose"
        | "abortonclose"
        | "log-health-checks"
        | "logasap"
        | "dontlog-normal"
        | "http-use-htx"
        | "tcp-smart-accept"
        | "tcp-smart-connect"
        | "splice-auto"
        | "splice-request"
        | "splice-response"
        | "nolinger"
        | "contstats"
        | "socket-stats"
        | "independent-streams"
        | "http-no-delay"
        | "http-pretend-keepalive"
        | "http-buffer-request"
        | "http-ignore-probes"
        | "h1-case-adjust-bogus-client"
        | "http-restrict-req-hdr-names" => cx.diags.warn(
            line,
            format!(
                "option {} не переносится: на поведение маршрутов не влияет",
                name.text
            ),
        ),
        other => cx
            .diags
            .error(line, format!("option {other}: не поддерживается")),
    }
}

/// `option httpchk [МЕТОД] [URI] [ВЕРСИЯ] [ХОСТ]`. Возвращает метод, uri и флаг «версия проигнорирована».
fn httpchk_args(rest: &[Word]) -> Result<(Option<String>, Option<String>, bool), String> {
    match rest {
        [] => Ok((None, None, false)),
        [one] if one.text.starts_with('/') => Ok((None, Some(one.text.clone()), false)),
        [method] => Ok((Some(method.text.clone()), None, false)),
        [method, uri] if uri.text.starts_with('/') => {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), false))
        }
        [method, uri, version]
            if uri.text.starts_with('/') && version.text.starts_with("HTTP/") =>
        {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), true))
        }
        _ => Err("option httpchk: заголовок Host в проверке не переносится".into()),
    }
}

fn no_option(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match rest.first().map(|w| w.text.as_str()) {
        Some("httpchk") | Some("tcp-check") => p.check = None,
        Some(other) => cx.diags.warn(
            line,
            format!("no option {other} не переносится: на поведение маршрутов не влияет"),
        ),
        None => cx.diags.error(line, "no option: нужно имя опции"),
    }
}

fn http_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-check: нужна подкоманда");
        return;
    };
    match kw {
        "send" => {
            let mut method = None;
            let mut uri = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].text.as_str() {
                    "meth" => {
                        method = args.get(i + 1).map(|w| w.text.clone());
                        i += 2;
                    }
                    "uri" => {
                        uri = args.get(i + 1).map(|w| w.text.clone());
                        i += 2;
                    }
                    "ver" => i += 2,
                    other => {
                        cx.diags.error(
                            line,
                            format!("http-check send: параметр \"{other}\" не переносится"),
                        );
                        return;
                    }
                }
            }
            let (prev_method, prev_uri) = match &p.check {
                Some(Check::Http { method, uri, .. }) => (method.clone(), uri.clone()),
                _ => (None, None),
            };
            p.check = Some(Check::Http {
                method: method.or(prev_method),
                uri: uri.or(prev_uri),
                line,
            });
        }
        "expect" => match args.get(1).map(|w| w.text.as_str()) {
            Some("status") => cx.diags.warn(
                line,
                "http-check expect status: критерий успеха проверки в UniProxy свой, проверьте",
            ),
            _ => cx.diags.error(
                line,
                "http-check expect: критерий успеха (string, rstatus, header) не переносится",
            ),
        },
        "connect" => {
            if args.len() > 1 {
                cx.diags.error(
                    line,
                    "http-check connect с параметрами (ssl, port, addr) не переносится",
                );
            }
        }
        "comment" => cx.diags.warn(line, "http-check comment не переносится"),
        other => cx
            .diags
            .error(line, format!("http-check {other}: не переносится")),
    }
}

fn tcp_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args.first().map(|w| w.text.as_str()) {
        Some("connect") if args.len() == 1 => p.check = Some(Check::Tcp { line }),
        Some("connect") => cx.diags.error(
            line,
            "tcp-check connect с параметрами (ssl, port) не переносится",
        ),
        Some(other) => cx.diags.error(
            line,
            format!("tcp-check {other}: скрипты проверки не переносятся"),
        ),
        None => cx.diags.error(line, "tcp-check: нужна подкоманда"),
    }
}

/// `http-request ...`. Нативно переводятся: `redirect location` с абсолютным адресом (фронтенд),
/// `set-header` / `del-header` без условия и с постоянным значением, `track-sc0`, `cache-use`,
/// `deny` по счётчику (лимит частоты — в `routes`). Всё остальное уходит в `http_request`
/// как есть: синтаксис проверяет UniProxy при сборке, ошибка даётся с номером строки.
fn http_request(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let line = d.line;
    let args = &d.words[1..];
    let Some(action) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-request: нужно действие");
        return;
    };
    let rest = &args[1..];
    let frontend = p.is_frontend();
    match action {
        "redirect" => {
            if frontend && let Some(rule) = native_redirect(rest, line, inherited, d) {
                p.http_rules.push(rule);
            } else {
                push_verbatim(p, d, false, inherited);
            }
        }
        "set-header" | "del-header" => {
            let native = match (action, rest) {
                ("set-header", [n, v]) if !v.text.contains('%') => Some((n, Some(v.text.clone()))),
                ("del-header", [n]) => Some((n, None)),
                _ => None,
            };
            let name = native.as_ref().map(|(n, _)| n.text.to_ascii_lowercase());
            match (native, name) {
                (Some((n, value)), Some(name)) if valid_header_name(&name) => {
                    if n.text.to_ascii_lowercase().starts_with("x-forwarded-") {
                        cx.diags.warn(
                            line,
                            format!("заголовок {} выставляет UniProxy сам: это переопределение может быть перезаписано", n.text),
                        );
                    }
                    let action = match value {
                        Some(v) => HttpAction::SetHeader { name, value: v },
                        None => HttpAction::DelHeader { name },
                    };
                    p.http_rules.push(HttpRule {
                        frontend,
                        inherited,
                        action,
                        cond: CondSrc::Always,
                        line,
                    });
                }
                _ => push_verbatim(p, d, false, inherited),
            }
        }
        "track-sc0" => {
            if !frontend {
                if !inherited {
                    cx.diags
                        .error(line, "http-request track-sc0 в backend не переносится");
                }
                return;
            }
            track(p, rest, line, cx);
        }
        "cache-use" => cache_ref(p, rest, line, cx, false),
        "deny" => {
            let cond = match rest {
                [kw, c @ ..] if kw.is("if") && !c.is_empty() => CondSrc::Words(c.to_vec(), line),
                _ => CondSrc::Always,
            };
            p.http_rules.push(HttpRule {
                frontend,
                inherited,
                action: HttpAction::Deny {
                    text: d.tail(1).to_string(),
                },
                cond,
                line,
            });
        }
        _ => push_verbatim(p, d, false, inherited),
    }
}

/// `http-response ...`: `cache-store` — ссылка на кеш, остальное переносится как есть.
fn http_response(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    match args.first().map(|w| w.text.as_str()) {
        Some("cache-store") => cache_ref(p, &args[1..], d.line, cx, true),
        _ => push_verbatim(p, d, true, inherited),
    }
}

fn push_verbatim(p: &mut Proxy, d: &Directive, response: bool, inherited: bool) {
    p.http_rules.push(HttpRule {
        frontend: p.is_frontend(),
        inherited,
        action: HttpAction::Verbatim {
            response,
            text: d.tail(1).to_string(),
        },
        cond: CondSrc::Always,
        line: d.line,
    });
}

/// `redirect location URL [code N] [if COND]` с абсолютным адресом. Иные формы — `None`:
/// они уходят в `http_request` как есть.
fn native_redirect(rest: &[Word], line: usize, inherited: bool, d: &Directive) -> Option<HttpRule> {
    let [kind, url, tail @ ..] = rest else {
        return None;
    };
    if !kind.is("location")
        || !(url.text.starts_with("http://") || url.text.starts_with("https://"))
        || url.text.contains('%')
    {
        return None;
    }
    let mut code = 302u16;
    let mut i = 0;
    let mut cond = CondSrc::Always;
    while i < tail.len() {
        match tail[i].text.as_str() {
            "code" => {
                let c = tail.get(i + 1)?;
                code = match c.text.parse::<u16>() {
                    Ok(n @ (301 | 302 | 303 | 307 | 308)) => n,
                    _ => return None,
                };
                i += 2;
            }
            "if" => {
                let c = &tail[i + 1..];
                if c.is_empty() {
                    return None;
                }
                cond = CondSrc::Words(c.to_vec(), line);
                break;
            }
            _ => return None,
        }
    }
    Some(HttpRule {
        frontend: true,
        inherited,
        action: HttpAction::Redirect {
            to: url.text.clone(),
            code,
            text: d.tail(1).to_string(),
        },
        cond,
        line,
    })
}

/// `cache-use NAME` / `cache-store NAME` без условия.
fn cache_ref(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>, store: bool) {
    let kw = if store { "cache-store" } else { "cache-use" };
    match rest {
        [name] => p.cache_refs.push(CacheRef {
            name: name.text.clone(),
            store,
            line,
        }),
        [name, kwc, ..] if kwc.is("if") || kwc.is("unless") => cx.diags.error(
            line,
            format!(
                "{kw} {}: условие не переносится: кеш сайта не умеет выбирать запросы",
                name.text
            ),
        ),
        _ => cx
            .diags
            .error(line, format!("{kw}: нужно имя секции cache")),
    }
}

/// `tcp-request ...`: только во фронтендах, с переносом как есть (`tcp.tcp_request`).
fn tcp_request(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    if !p.is_frontend() {
        if !inherited {
            cx.diags.error(
                d.line,
                "tcp-request в backend не переносится: правила приёма задаются во фронтенде",
            );
        }
        return;
    }
    p.tcp_rules.push(TcpRule {
        text: d.tail(1).to_string(),
        inherited,
        line: d.line,
    });
}

/// `compression algo ...` / `compression type ...` / `compression offload`.
fn compression(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [kw, names @ ..] if kw.is("algo") && !names.is_empty() => {
            let mut algos = Vec::new();
            for w in names {
                match w.text.as_str() {
                    a @ ("gzip" | "deflate" | "br" | "identity") => algos.push(a.to_string()),
                    "raw-deflate" => {
                        cx.diags.error(line, "compression algo raw-deflate не переносится: UniProxy не умеет raw deflate, нужен gzip, deflate или br");
                        return;
                    }
                    other => {
                        cx.diags.error(line, format!("compression algo {other}: алгоритм не переносится; поддерживаются gzip, deflate, br"));
                        return;
                    }
                }
            }
            p.compress_algos = Some((algos, line));
        }
        [kw, types @ ..] if kw.is("type") && !types.is_empty() => {
            if let Some(bad) = types.iter().find(|t| !t.text.contains('/')) {
                cx.diags.error(
                    line,
                    format!(
                        "compression type \"{}\": нужен тип вида text/html",
                        bad.text
                    ),
                );
                return;
            }
            p.compress_types = Some((
                types.iter().map(|t| t.text.to_ascii_lowercase()).collect(),
                line,
            ));
        }
        [kw] if kw.is("offload") => cx.diags.warn(
            line,
            "compression offload не переносится: UniProxy сжимает ответы сам",
        ),
        _ => cx.diags.error(
            line,
            "compression: ожидалось algo ..., type ... или offload",
        ),
    }
}

/// `track-sc0 src|hdr(имя) [table NAME]`.
fn track(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(key) = rest.first() else {
        cx.diags.error(line, "track-sc0: нужен ключ");
        return;
    };
    let key = if key.text == "src" {
        TrackKey::Src
    } else if let Some(name) = key
        .text
        .strip_prefix("hdr(")
        .or_else(|| key.text.strip_prefix("req.hdr("))
        .and_then(|r| r.strip_suffix(')'))
    {
        TrackKey::Header(name.to_ascii_lowercase())
    } else {
        cx.diags.error(
            line,
            format!(
                "track-sc0 {}: ключ не поддерживается (src или hdr(имя))",
                key.text
            ),
        );
        return;
    };
    let table = match &rest[1..] {
        [] => None,
        [t, name] if t.is("table") => Some(name.text.clone()),
        _ => {
            cx.diags
                .error(line, "track-sc0: допустимо только \"table ИМЯ\"");
            return;
        }
    };
    p.track_sc0 = Some(Track { key, table, line });
}

pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
