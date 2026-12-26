//! Интерпретация директив одной секции (с унаследованными строками из `defaults`).
//!
//! Здесь каждая директива либо учитывается (поля структуры `Proxy`), либо даёт предупреждение
//! (не переносится, но безопасно), либо ошибку (поддержка отсутствует, и без неё нарушится
//! безопасность или маршрутизация). Неизвестная директива — ошибка.
//! Правила для ACL и условий разбираются позже, в `cond.rs`, когда известны все ACL секции.

mod acl;
mod balance;
mod bandwidth;
mod bind;
mod bind_opts;
mod ident_keys;
mod cache;
mod check_connect;
mod check_list;
mod check_more;
mod check_expect;
mod check_vars;
mod checks;
pub(crate) mod command_sockets;
pub(crate) mod compression;
pub(crate) mod decompression;
pub(crate) mod email_alert;
mod cookie;
mod errorpages;
pub(crate) mod external;
mod filters;
mod forwardfor;
mod http_reuse;
mod hash;
mod healthcheck_section;
pub(crate) mod http_rules;
pub(crate) mod logging;
mod monitor;
mod option;
mod own_table;
mod persist;
pub(crate) mod place;
pub(crate) mod quic;
mod server;
mod server_dns;
pub mod server_from;
mod server_more;
mod server_proxy;
mod server_socket;
mod process;
mod run;
pub(crate) mod stop;
mod tune;
mod global_vars;
pub(crate) mod h1_case;
mod http_codes;
pub(crate) mod ocsp;
pub(crate) mod tls_defaults;
mod tls_lists;
mod tls_versions;
mod server_template;
mod server_tls;
mod site_opts;
mod spoe;
pub(crate) mod stats;
mod stick_table;
mod tables;
pub(crate) mod tcp;
mod timeouts;
mod use_backend;

pub(crate) use self::acl::AclDef;
pub(crate) use self::bandwidth::{BandwidthFilter, Shared};
pub(crate) use self::bind::CertSource;
pub(crate) use self::cache::CacheRef;
pub(crate) use self::check_list::{Item, Request, RuleKind, first_real, next_real};
pub(crate) use self::check_more::CheckExtra;
pub(crate) use self::checks::Check;
pub(crate) use self::http_rules::{HttpAction, HttpRule, valid_header_name};
pub(crate) use self::logging::{GlobalOpts, LogOpts, global as global_opt};
pub(crate) use self::run::global as global_run;
pub(crate) use self::stop::global as global_stop;
pub(crate) use self::tune::{Side, Tune, global as global_tune};
pub(crate) use self::global_vars::{SetValue, SetVar, global as global_vars};
pub(crate) use self::http_codes::global as global_http_codes;
pub(crate) use self::process::{Process, global as global_process};
pub(crate) use self::persist::PersistOpts;
pub(crate) use self::place::{UnixBind, global as global_place};
pub(crate) use self::server::{NamedRef, Server};
pub(crate) use self::server_socket::SocketOpts;
pub(crate) use self::site_opts::SiteOpts;
pub(crate) use self::spoe::SpoeFilterRef;
pub(crate) use self::stick_table::{StickLine, StickTable};
pub(crate) use self::use_backend::CondSrc;

use self::acl::acl;
use self::balance::balance_directive;
use self::hash::{affinity_directive, hash_factor_directive, hash_type_directive};
pub(crate) use self::bind::Bind;
use self::bind::bind;
use self::check_more::{http_check, tcp_check};
use self::cookie::{cookie, dynamic_cookie_key};
use self::errorpages::{errorfile, errorloc, http_error};
use self::logging::{error_log_format, log_format, log_format_sd, log_tag, section_log};
use self::persist::{fullconn, max_keep_alive_queue, one_more, retry_on, use_server};
use self::site_opts::{capture, send_name_header, restrict_names, unique_id, after_response};
use self::compression::compression;
use self::email_alert::{EmailAlertLines, email_alert};
use self::http_rules::{http_request, http_response};
use self::option::{no_option, option};
use self::server::{ServerParams, default_server, server};
use self::server_template::server_template;
use self::stick_table::{stick_line, stick_table};
use self::tables::{IGNORED_PROXY, REFUSED_PROXY};

pub(crate) use self::tcp::TcpRule;
use self::tcp::{tcp_request, tcp_response};
use self::timeouts::timeout;
pub(crate) use self::use_backend::UseRule;
use self::use_backend::{default_backend, use_backend};
use crate::diag::Diags;
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use std::collections::HashMap;
use std::path::Path;
use std::borrow::Cow;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::Balance;

/// Контекст разбора: накопитель диагностик и каталог для map-файлов.
pub struct Ctx<'a> {
    pub diags: &'a mut Diags,
    pub base_dir: Option<&'a Path>,
    /// What the rules are compiled with, before the ACLs of their section.
    pub acls: AclSet,
    /// `unix-bind` of the global section.
    pub unix_bind: UnixBind,
    /// `ssl-default-bind-*` and `ssl-default-server-*` of the global section.
    pub tls_defaults: tls_defaults::TlsDefaults,
    /// Some server is behind a SOCKS4 proxy: only then checks have to say whether they are as well.
    pub socks4: bool,
    /// `h1-case-adjust`, `h1-case-adjust-file` of the global section.
    pub h1_case: h1_case::H1Case,
    /// Header rules that may become the native `headers:` of a route, see `lift`.
    pub lift: crate::lift::Lift,
    /// The sections that have been read, for `from` of a server line.
    pub origins: server_from::Origins,
    /// The servers that others `track`, as (backend, server).
    pub tracked: std::collections::HashSet<(String, String)>,
    /// The block `dns` of the result: a server says itself only what is not in it.
    pub dns: uniproxy_config::model::Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tcp,
    Http,
    Spop,
}

#[derive(Debug, Clone)]
pub struct Proxy {
    pub kind: Kind,
    pub name: Option<String>,
    pub line: usize,
    /// HAProxy `id` and `guid` of the section (see ident_keys).
    pub ident: uniproxy_config::model::Ident,
    pub mode: Mode,
    pub binds: Vec<Bind>,
    /// `bind quic4@...` lines: HTTP/3 (see quic.rs).
    pub quic: Vec<quic::QuicBind>,
    pub servers: Vec<Server>,
    pub default_server: ServerParams,
    /// `default-server name NAME` lines of the section itself.
    pub named_defaults: HashMap<String, ServerParams>,
    pub default_backend: Option<(String, usize)>,
    pub uses: Vec<UseRule>,
    pub acls: Vec<AclDef>,
    /// Все правила http-request/http-response в порядке объявления (нативные и как есть).
    pub http_rules: Vec<HttpRule>,
    /// `tcp-request` в порядке объявления (только фронтенды).
    pub tcp_rules: Vec<TcpRule>,
    /// `tcp-response` (the rules on what the server says first), in the order declared.
    pub tcp_response: Vec<TcpRule>,
    /// `quic-initial`, likewise.
    pub quic_rules: Vec<TcpRule>,
    /// `cache-use` / `cache-store`: ссылки на секции `cache`.
    pub cache_refs: Vec<CacheRef>,
    /// `option forwardfor` of this section, see `forwardfor`.
    pub xff: Option<forwardfor::Xff>,
    /// Line of `http-reuse never`: the backend keeps no idle connection.
    pub reuse_never: Option<usize>,
    /// `use-fcgi-app NAME` and its line: the backend talks FastCGI with that application.
    pub fcgi_app: Option<(String, usize)>,
    /// `compression algo ...` (имена как в haproxy.cfg, `identity` тоже здесь) и его строка.
    pub compress_algos: Option<(Vec<String>, usize)>,
    /// `compression type ...` и его строка.
    pub compress_types: Option<(Vec<String>, usize)>,
    /// `algo-req`, `type-req`, `minsize-*` и `direction` (см. compression.rs).
    pub compress: compression::CompressOpts,
    /// `decompression` (см. decompression.rs).
    pub decompression: decompression::DecompOpts,
    pub balance: Option<(Balance, usize)>,
    /// `hash-type`: метод, функция и модификатор (без ограничения нагрузки), и строка.
    pub hash_type: Option<(uniproxy_config::model::HashConfig, usize)>,
    /// `hash-balance-factor`: `None` — 0 (выключено); и строка.
    pub hash_factor: Option<(Option<u32>, usize)>,
    /// `hash-preserve-affinity`
    pub hash_affinity: Option<uniproxy_config::model::Affinity>,
    pub check: Option<Check>,
    /// Таймауты в миллисекундах: ключ — имя директивы (`connect`, `server`, ...), значение и строка.
    pub timeouts: HashMap<String, (u64, usize)>,
    pub maxconn: Option<(u64, usize)>,
    /// `backlog`: the listen backlog of every bind of the section that has none of its own.
    pub backlog: Option<(u32, usize)>,
    /// `rate-limit sessions`
    pub session_rate: Option<(u64, usize)>,
    pub retries: Option<(u64, usize)>,
    pub stick_tables: Vec<StickTable>,
    /// `stick` lines: how clients are kept on a server (see routes/stick.rs).
    pub stick: Vec<StickLine>,
    /// `filter bwlim-in|bwlim-out` (see routes/bandwidth.rs).
    pub bandwidth: Vec<BandwidthFilter>,
    /// `filter spoe [engine NAME] config FILE`, resolved into `spoe_engines` after all sections load.
    pub spoe_filters: Vec<SpoeFilterRef>,
    /// Resolved SPOE engine names attached to this proxy.
    pub spoe_engines: Vec<uniproxy_config::model::RuleText>,
    /// Секция помечена `disabled`: её не переносим.
    pub disabled: Option<usize>,
    /// Cookie persistence, retries, use-server and fullconn (see persist).
    pub persist: PersistOpts,
    /// Health checks beyond the check kind: http-check send/expect and tcp-check steps.
    pub checks: CheckExtra,
    /// Site options: connection mode, captures, unique-id and http-after-response.
    pub site: SiteOpts,
    /// Log format and tag.
    pub logs: LogOpts,
    /// errorfile / errorloc entries, with their line.
    pub errors: Vec<(uniproxy_config::model::ErrorEntry, usize)>,
    /// errorfiles NAME, with its line.
    pub errorfiles: Option<(String, usize)>,
    /// `email-alert` settings (see email_alert.rs).
    pub email_alert: email_alert::EmailAlertLines,
    /// `source`, keep-alive and linger (see server_socket.rs).
    pub sockets: SocketOpts,
    /// `monitor-uri`, `monitor fail` (see monitor.rs).
    pub monitor: monitor::Monitor,
    /// `stats ...` (see stats.rs).
    pub stats: stats::Stats,
    /// `filter-config` and those who switch it (see filters.rs).
    pub filters: filters::Switches,
}

impl Proxy {
    fn new(kind: Kind, name: Option<String>, line: usize) -> Self {
        Proxy {
            kind,
            name,
            line,
            ident: Default::default(),
            mode: Mode::Tcp,
            binds: Vec::new(),
            quic: Vec::new(),
            servers: Vec::new(),
            default_server: ServerParams::default(),
            named_defaults: HashMap::new(),
            default_backend: None,
            uses: Vec::new(),
            acls: Vec::new(),
            http_rules: Vec::new(),
            tcp_rules: Vec::new(),
            tcp_response: Vec::new(),
            quic_rules: Vec::new(),
            cache_refs: Vec::new(),
            xff: None,
            reuse_never: None,
            compress_algos: None,
            compress_types: None,
            compress: Default::default(),
            decompression: Default::default(),
            balance: None,
            hash_type: None,
            hash_factor: None,
            hash_affinity: None,
            check: None,
            timeouts: HashMap::new(),
            maxconn: None,
            backlog: None,
            session_rate: None,
            retries: None,
            stick_tables: Vec::new(),
            stick: Vec::new(),
            monitor: Default::default(),
            stats: Default::default(),
            filters: Default::default(),
            bandwidth: Vec::new(),
            spoe_filters: Vec::new(),
            spoe_engines: Vec::new(),
            disabled: None,
            persist: PersistOpts::default(),
            checks: CheckExtra::default(),
            site: SiteOpts::default(),
            logs: LogOpts::default(),
            errors: Vec::new(),
            errorfiles: None,
            fcgi_app: None,
            email_alert: EmailAlertLines::default(),
            sockets: SocketOpts::default(),
        }
    }

    pub fn is_frontend(&self) -> bool {
        matches!(self.kind, Kind::Frontend | Kind::Listen)
    }

    /// A healthcheck section takes the rules of a backend's check, so it counts as one.
    pub fn is_backend(&self) -> bool {
        matches!(self.kind, Kind::Backend | Kind::Listen | Kind::Healthcheck)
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
            Kind::Errors => "http-errors",
            Kind::Resolvers => "resolvers",
            Kind::CrtStore => "crt-store",
            Kind::Acme => "acme",
            Kind::Healthcheck => "healthcheck",
            Kind::FcgiApp => "fcgi-app",
            Kind::Ring => "ring",
            Kind::Mailers => "mailers",
            Kind::LogForward => "log-forward",
            Kind::LogProfile => "log-profile",
            Kind::Loggers => "loggers",
            Kind::Peers => "peers",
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
    let own = name.clone().filter(|_| body.iter().any(|d| d.words[0].is("stick-table")));
    let mut p = Proxy::new(kind, name, line);
    let mut redirects = Vec::new();
    // (An inherited line may be left out, and then fewer of them are inherited.)
    let left_out = body.len();
    let body = filters::settle(&mut p, body, own_from, cx);
    let own_from = own_from - (left_out - body.len());
    for (i, d) in body.iter().enumerate() {
        let d = own.as_ref().map_or(Cow::Borrowed(&**d), |own| own_table::named(d, own));
        if kind != Kind::Healthcheck && d.words[0].is("redirect") {
            redirects.push((d, i < own_from));
            continue;
        }
        apply(&mut p, &d, cx, i < own_from);
    }
    let lines = redirects.iter().map(|(d, _)| d.line).collect();
    // HAProxy runs the `redirect` lines after every `http-request` rule of the section.
    for (d, inherited) in redirects {
        if !wrong_section(&p, &d, cx, inherited, &[Kind::Frontend, Kind::Backend, Kind::Listen]) {
            http_request(&mut p, &http_rules::as_http_request(&d), cx, inherited);
        }
    }
    monitor::rules(&mut p, cx);
    stats::finish(&mut p, lines, cx);
    filters::apply(&mut p);
    cx.origins.keep(&p);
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
const NAMED: &[Kind] = &[Kind::Frontend, Kind::Backend, Kind::Listen];
const BACK: &[Kind] = &[Kind::Backend, Kind::Listen];

fn apply(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    let line = d.line;

    if p.kind == Kind::Healthcheck {
        healthcheck_section::directive(p, d, cx);
        return;
    }
    if let Some((_, why)) = REFUSED_PROXY.iter().find(|(name, _)| *name == kw) {
        cx.diags.error(line, format!("{kw}: {why}"));
        return;
    }
    if matches!(kw, "load-server-state-from-file" | "server-state-file-name") {
        crate::server_state::proxy(p, d, cx);
        return;
    }
    if kw == "http-reuse" {
        http_reuse::directive(p, args, line, inherited, cx);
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
        "server-template" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                server_template(p, args, line, cx);
            }
        }
        "id" | "guid" => {
            if !wrong_section(p, d, cx, inherited, NAMED) {
                ident_keys::proxy_ident(p, kw, args, line, cx);
            }
        }
        "default-server" => default_server(p, d, cx, inherited),
        "balance" => balance_directive(p, d, cx, inherited),
        "hash-type" => hash_type_directive(p, d, cx, inherited),
        "hash-preserve-affinity" => affinity_directive(p, d, cx, inherited),
        "hash-balance-factor" => hash_factor_directive(p, d, cx, inherited),
        "default_backend" => default_backend(p, d, cx, inherited),
        "use_backend" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                use_backend(p, args, line, d.tail(2), cx);
            }
        }
        "use-fcgi-app" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                crate::fcgi::use_fcgi_app(p, args, line, cx.diags);
            }
        }
        "acl" => acl(p, d, cx),
        "monitor-uri" => monitor::uri(p, d, cx, inherited),
        "monitor" => monitor::fail(p, d, cx, inherited),
        "stats" => stats::directive(p, d, cx, inherited),
        "http-request" | "http-response" | "http-after-response" | "tcp-request" | "tcp-response" if sets_nice(d) => {
            cx.diags.warn(line, format!("{kw}: set-nice опущен: потоки не делят запросы на важные и неважные, каждый обслуживается по очереди"));
        }
        "http-request" => http_request(p, d, cx, inherited),
        "http-response" => http_response(p, d, cx, inherited),
        "tcp-request" => tcp_request(p, d, cx, inherited),
        "tcp-response" => tcp_response(p, d, cx, inherited),
        "quic-initial" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                p.quic_rules.push(TcpRule { text: d.tail(1).to_string(), inherited, line });
            }
        }
        "compression" => compression(p, args, line, cx),
        "decompression" => decompression::directive(p, d, cx, inherited),
        "filter-sequence" => filters::sequence(args, line, cx),
        // See `filters::settle`.
        "filter-enable" | "filter-disable" => {}
        "filter" | "filter-config" => bandwidth::filter(p, args, line, kw == "filter-config", cx),
        "stick" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                stick_line(p, d, cx);
            }
        }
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
        "email-alert" => email_alert(p, d, cx, inherited),
        "cookie" => {
            if !wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen]) {
                cookie(p, args, line, cx);
            }
        }
        "dynamic-cookie-key" => {
            if !wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen]) {
                dynamic_cookie_key(p, args, line, cx);
            }
        }
        "retry-on" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                retry_on(p, args, line, cx);
            }
        }
        "be-unpublished" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                p.persist.be_unpublished = Some(line);
            }
        }
        "force-be-switch" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                one_more(&mut p.persist.force_be_switch, d, cx);
            }
        }
        "force-persist" | "ignore-persist" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                let list = if kw == "force-persist" { &mut p.persist.force } else { &mut p.persist.ignore };
                one_more(list, d, cx);
            }
        }
        "use-server" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                use_server(p, d, cx);
            }
        }
        "fullconn" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                fullconn(p, args, line, cx);
            }
        }
        "max-keep-alive-queue" => {
            if !wrong_section(p, d, cx, inherited, BACK) {
                max_keep_alive_queue(p, args, line, cx);
            }
        }
        "capture" | "declare" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                capture(p, kw, args, line, cx);
            }
        }
        "unique-id-format" | "unique-id-header" => {
            if !wrong_section(p, d, cx, inherited, FRONT) {
                unique_id(p, kw, args, line, cx);
            }
        }
        "http-send-name-header" => send_name_header(p, args, line, cx),
        "http-restrict-req-hdr-names" => restrict_names(p, args, line, cx),
        "http-after-response" => after_response(p, d, inherited),
        "log-format" => log_format(p, args, line, cx),
        "log-format-sd" => log_format_sd(p, args, line, cx),
        "error-log-format" => error_log_format(p, args, line, cx),
        "log-tag" => log_tag(p, args, line, cx),
        "log" => section_log(p, d, cx),
        "errorfile" => errorfile(p, args, line, cx),
        "http-error" => http_error(p, args, line, cx),
        "errorloc" | "errorloc302" | "errorloc303" => errorloc(p, kw, args, line, cx),
        "errorfiles" => match args {
            [name] => p.errorfiles = Some((name.text.clone(), line)),
            _ => cx.diags.error(line, "errorfiles: нужно имя секции"),
        },
        "maxconn" => {
            if let Some(n) = one_number(args, line, "maxconn", cx) {
                p.maxconn = Some((n, line));
            }
        }
        "backlog" => {
            if let Some(n) = one_number(args, line, "backlog", cx) {
                if (1..=65535).contains(&n) {
                    p.backlog = Some((n as u32, line));
                } else {
                    cx.diags.error(line, format!("backlog {n}: число от 1 до 65535"));
                }
            }
        }
        "rate-limit" => match args {
            [what, rest @ ..] if what.is("sessions") => {
                if let Some(n) = one_number(rest, line, "rate-limit sessions", cx) {
                    p.session_rate = Some((n, line));
                }
            }
            _ => cx.diags.error(line, "rate-limit: поддерживается только rate-limit sessions <число>"),
        },
        "retries" => {
            if let Some(n) = one_number(args, line, "retries", cx) {
                p.retries = Some((n, line));
            }
        }
        "localpeer" if p.kind == Kind::Global => {}
        "disabled" => p.disabled = Some(line),
        // The last of the two counts, also one that the defaults gave (cfgparse-listen.c).
        "enabled" => p.disabled = None,
        "option" => option(p, args, line, cx, inherited),
        "persist" => {
            if !wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen]) {
                persist::persist_rdp(p, args, line, cx);
            }
        }
        "no" => match args {
            [o, rest @ ..] if o.is("option") => no_option(p, rest, line, cx),
            [o] if o.is("log") => {
                p.logs.on = false;
                p.logs.global = false;
                p.logs.targets.clear();
                p.logs.to.clear();
                p.logs.profile = None;
            }
            _ => cx.diags.warn(
                line,
                "директива с \"no\" не переносится: на поведение маршрутов не влияет",
            ),
        },
        "http-check" if check_vars::is_var_rule(args.first()) => check_vars::var_rule(p, d, true, cx),
        "tcp-check" if check_vars::is_var_rule(args.first()) => check_vars::var_rule(p, d, false, cx),
        "external-check" => external::directive(p, args, line, cx, inherited),
        "http-check" => http_check(p, args, line, cx),
        "tcp-check" => tcp_check(p, args, line, cx),
        "max-session-srv-conns" => {
            if one_number(args, line, "max-session-srv-conns", cx).is_some() {
                cx.diags.warn(line, "max-session-srv-conns не переносится: сессия здесь не держит простаивающие соединения к серверам");
            }
        }
        _ if server_socket::directive(p, d, cx, inherited) => {}
        _ => cx
            .diags
            .error(line, format!("неизвестная директива \"{kw}\"")),
    }
}

fn set_mode(p: &mut Proxy, args: &[Word], d: &Directive, cx: &mut Ctx<'_>) {
    match args {
        [m] if m.is("tcp") => p.mode = Mode::Tcp,
        [m] if m.is("http") => p.mode = Mode::Http,
        [m] if m.is("spop") => {
            if matches!(p.kind, Kind::Frontend | Kind::Listen) {
                cx.diags.error(d.line, "mode spop допускается только в секции backend");
            } else {
                p.mode = Mode::Spop;
            }
        }
        [m] => cx.diags.error(
            d.line,
            format!("режим \"{}\" не поддерживается: нужен tcp, http или spop", m.text),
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

/// A rule that only says how often its task gets a turn: `http-request set-nice <n>`, `tcp-request content set-nice <n>`.
fn sets_nice(d: &Directive) -> bool {
    let of_tcp = d.words[0].text.starts_with("tcp-");
    d.words.get(if of_tcp { 2 } else { 1 }).is_some_and(|action| action.is("set-nice"))
}
