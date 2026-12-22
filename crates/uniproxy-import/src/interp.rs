//! Интерпретация директив одной секции (с унаследованными строками из `defaults`).
//!
//! Здесь каждая директива либо учитывается (поля структуры `Proxy`), либо даёт предупреждение
//! (не переносится, но безопасно), либо ошибку (поддержка отсутствует, и без неё нарушится
//! безопасность или маршрутизация). Неизвестная директива — ошибка.
//! Правила для ACL и условий разбираются позже, в `cond.rs`, когда известны все ACL секции.

mod acl;
mod balance;
mod hash;
mod bind;
mod cache;
mod checks;
mod compression;
mod http_rules;
mod option;
mod server;
mod stick_table;
mod tables;
mod tcp;
mod timeouts;
mod use_backend;

pub(crate) use self::acl::AclDef;
pub(crate) use self::cache::CacheRef;
pub(crate) use self::checks::Check;
pub(crate) use self::http_rules::{HttpAction, HttpRule, valid_header_name};
pub(crate) use self::server::Server;
pub(crate) use self::stick_table::{StickTable, Track, TrackKey};
pub(crate) use self::use_backend::CondSrc;

use self::acl::acl;
use self::balance::balance_directive;
use self::hash::{hash_factor_directive, hash_type_directive};
use self::bind::{Bind, bind};
use self::checks::{http_check, tcp_check};
use self::compression::compression;
use self::http_rules::{http_request, http_response};
use self::option::{no_option, option};
use self::server::{ServerParams, default_server, server};
use self::stick_table::stick_table;
use self::tables::{IGNORED_PROXY, REFUSED_PROXY};
use self::tcp::{TcpRule, tcp_request};
use self::timeouts::timeout;
use self::use_backend::{UseRule, default_backend, use_backend};
use crate::diag::Diags;
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use std::collections::HashMap;
use std::path::Path;
use uniproxy_config::model::Balance;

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
    /// `hash-type`: метод, функция и модификатор (без ограничения нагрузки), и строка.
    pub hash_type: Option<(uniproxy_config::model::HashConfig, usize)>,
    /// `hash-balance-factor`: `None` — 0 (выключено); и строка.
    pub hash_factor: Option<(Option<u32>, usize)>,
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
            hash_type: None,
            hash_factor: None,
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
        "default-server" => default_server(p, d, cx, inherited),
        "balance" => balance_directive(p, d, cx, inherited),
        "hash-type" => hash_type_directive(p, d, cx, inherited),
        "hash-balance-factor" => hash_factor_directive(p, d, cx, inherited),
        "default_backend" => default_backend(p, d, cx, inherited),
        "use_backend" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                use_backend(p, args, line, cx);
            }
        }
        "acl" => acl(p, d, cx),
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
