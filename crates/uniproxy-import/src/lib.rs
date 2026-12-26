//! uniproxy-import: перевод `haproxy.cfg` в YAML-конфиг UniProxy.
//!
//! Конвейер: `sections` (разбор на секции) → `interp` (директивы секции с наследованием
//! из `defaults`) → `routes` (сайты, TCP-листенеры, правила ACL из `cond`) → `emit` (YAML)
//! → проверка `uniproxy_config::from_yaml`. Выдаётся YAML только без ошибок.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashMap;
use std::path::Path;

pub use diag::{Diagnostic, Severity};
pub use read_file::text as read_config;
pub use server_line::{Around, SERVER_KEYWORDS, ServerLine, server_line};

mod guids;
mod acme;
mod bases;
mod certstore;
mod cond;
mod crt_list_file;
mod diag;
mod emit;
mod env;
mod error_pages;
mod extras;
mod fcgi;
mod interp;
mod lift;
mod lexer;
mod log_forwards;
mod log_profiles;
mod loggers_section;
mod mailers;
mod peers;
mod read_file;
mod refused;
mod resolvers;
mod rings;
mod routes;
mod server_state;
mod stats_file;
mod sections;
mod server_line;
mod spoe;
mod time;

use diag::Diags;
use interp::{Ctx, GlobalOpts, Proxy};
use sections::{Directive, Kind, Section};
use uniproxy_acl::cond::AclSet;

/// Так начинается сообщение о том, что импортёр сам себя не понял: это ошибка импортёра, а не файла.
pub const OWN_BUG: &str = "сгенерированный конфиг не прошёл проверку UniProxy (внутренняя ошибка)";

/// Результат конвертации.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    /// YAML, если конвертация прошла без ошибок. Иначе `None`.
    pub yaml: Option<String>,
    /// Предупреждения и ошибки, по возрастанию строки.
    pub diagnostics: Vec<Diagnostic>,
}

impl Conversion {
    /// Код выхода CLI: 0 — чисто, 1 — есть ошибки, 2 — только предупреждения.
    pub fn exit_code(&self) -> i32 {
        if self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            1
        } else if !self.diagnostics.is_empty() {
            2
        } else {
            0
        }
    }
}

/// Конвертирует текст `haproxy.cfg`. `file_name` попадает в шапку YAML.
/// `base_dir` — каталог, относительно которого ищутся map-файлы (если `None`, map — ошибка).
pub fn convert(src: &str, file_name: &str, base_dir: Option<&Path>) -> Conversion {
    let mut diags = Diags::new();
    let (sections, env) = sections::parse(src, &mut diags);
    // The directives as HAProxy reads them, after `setenv`: what a header rule may be read by.
    let directives: Vec<&Directive> = sections.iter().flat_map(|s| &s.body).collect();

    let built = {
        let mut cx = Ctx {
            diags: &mut diags,
            base_dir,
            acls: base_dir.map_or_else(AclSet::new, |dir| AclSet::new().with_base_dir(dir)),
            unix_bind: interp::UnixBind::default(),
            tls_defaults: Default::default(),
            h1_case: Default::default(),
            origins: Default::default(),
            tracked: Default::default(),
            socks4: sections.iter().flat_map(|s| &s.body).any(|d| d.words.iter().any(|w| w.is("socks4"))),
            lift: lift::Lift::of(&directives, sections.iter().any(|s| s.kind == Kind::Cache)),
        };
        run(&sections, &env, &mut cx)
    };

    let Some(built) = built else {
        return failed(diags);
    };
    if diags.has_errors() {
        return failed(diags);
    }
    if built.sites.is_empty() && built.tcp.is_empty() && built.log_forwards.is_empty() {
        diags.error(
            0,
            "нет ни HTTP-сайтов, ни TCP-листенеров: переносить нечего",
        );
        return failed(diags);
    }

    check_listeners(&built, &mut diags);
    if diags.has_errors() {
        return failed(diags);
    }

    let body = emit::render(&built);
    let diagnostics = diags.into_sorted();
    let mut yaml = String::new();
    yaml.push_str(&format!(
        "# Сгенерировано uniproxy-import из {}.\n",
        comment(file_name)
    ));
    let warnings: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .collect();
    if warnings.is_empty() {
        yaml.push_str("# Предупреждений нет.\n");
    } else {
        yaml.push_str(&format!("# Предупреждения ({}):\n", warnings.len()));
        for w in warnings {
            let loc = if w.line == 0 {
                "весь файл".to_string()
            } else {
                format!("строка {}", w.line)
            };
            yaml.push_str(&format!("#   {loc}: {}\n", comment(&w.message)));
        }
    }
    yaml.push_str(&body);
    // Validate the final YAML with its comment header included, so the importer never emits text
    // that uniproxy-config did not accept.
    if let Err(errors) = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml") {
        let mut diags = Diags::new();
        for d in diagnostics {
            match d.severity {
                Severity::Warning => diags.warn(d.line, d.message),
                Severity::Error => diags.error(d.line, d.message),
            }
        }
        match refused::by_lines(&errors, &yaml, &sections) {
            Some(told) => told.into_iter().for_each(|(line, message)| diags.error(line, message)),
            None => {
                let text: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
                diags.error(0, format!("{OWN_BUG}: {}", text.join("; ")));
            }
        }
        return failed(diags);
    }
    Conversion {
        yaml: Some(yaml),
        diagnostics,
    }
}

/// Два listener-а на одном порту с пересекающимися адресами — ошибка. Проверяем заранее, чтобы
/// сообщить, какие именно listener-ы конфликтуют, а не получить общую ошибку проверки YAML.
fn check_listeners(built: &routes::Built, diags: &mut Diags) {
    let main = [("HTTP", &built.http), ("HTTPS", &built.https)].into_iter().filter_map(|(name, l)| l.as_ref().map(|(a, o)| (name.to_string(), a, o)));
    let more = built.more.iter().map(|l| (format!("{} ({})", l.name, if l.tls { "HTTPS" } else { "HTTP" }), &l.address, &l.opts));
    // (The addresses of one of them have been sorted out.)
    let mut all: Vec<(String, uniproxy_config::model::Address)> =
        main.chain(more).flat_map(|(name, first, opts)| opts.all(first).map(move |a| (name.clone(), a.clone()))).collect();
    for l in &built.tcp {
        all.push((format!("TCP {}", emit::addr(&l.listen)), l.listen.clone()));
    }
    let of_logs = |binds: fn(&log_forwards::ForwardOut) -> &Vec<String>| {
        let addrs = built.log_forwards.iter().flat_map(move |f| binds(f).iter().map(move |text| (format!("log-forward {} ({text})", f.name), text)));
        addrs.filter_map(|(name, text)| Some((name, uniproxy_config::value::parse_address(text).ok()?))).collect::<Vec<_>>()
    };
    all.extend(of_logs(|f| &f.bind));
    apart(&all, diags);
    let mut datagrams = of_logs(|f| &f.dgram_bind);
    datagrams.extend(built.http3.iter().flat_map(|(first, opts)| opts.all(first).map(|a| ("HTTP/3".to_owned(), a.clone()))));
    apart(&datagrams, diags);
}

/// (There may be thousands of them: those of one port are compared.)
fn apart(all: &[(String, uniproxy_config::model::Address)], diags: &mut Diags) {
    let mut by_port: HashMap<Option<u16>, Vec<usize>> = HashMap::new();
    for (i, (name, addr)) in all.iter().enumerate() {
        let same = by_port.entry(addr.port()).or_default();
        for (other, _) in same.iter().map(|&i| &all[i]).filter(|(_, b)| b.overlaps(addr)) {
            diags.error(0, format!("слушатели {other} и {name} конфликтуют: один порт и пересекающиеся адреса"));
        }
        same.push(i);
    }
}

/// Text for a comment of the YAML. A line break or any other character that YAML reads as one would
/// end the comment, and what follows would be read as configuration: such characters are escaped.
/// So is a byte order mark, with which YAML refuses the whole file.
fn comment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}') {
            out.push_str(&format!("\\u{:04X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn failed(diags: Diags) -> Conversion {
    Conversion {
        yaml: None,
        diagnostics: diags.into_sorted(),
    }
}

/// Полный проход по секциям. `None` — структурная ошибка, которую нельзя обойти.
fn run(sections: &[Section], env: &env::Env, cx: &mut Ctx<'_>) -> Option<routes::Built> {
    let mut named: HashMap<&str, usize> = HashMap::new();
    for (i, s) in sections.iter().enumerate() {
        if s.kind == Kind::Defaults
            && let Some(n) = &s.name
        {
            named.entry(n.as_str()).or_insert(i);
        }
    }

    let mut globals = GlobalOpts::default();
    for s in sections.iter().filter(|s| s.kind == Kind::Global) {
        for d in &s.body {
            global_directive(d, cx, &mut globals);
        }
    }
    cx.unix_bind = globals.unix_bind.clone();
    let profiles = log_profiles::build(sections, cx.diags);
    let loggers = loggers_section::build(sections, cx.diags);
    if let Some((name, line)) = globals.profile.clone() {
        let mut opts = interp::logging::LogOpts { profile: Some((name, line)), tag: globals.tag.clone(), ..Default::default() };
        log_profiles::apply(&mut opts, &profiles, cx.diags);
        globals.tag = opts.tag;
        if opts.format.is_some() || opts.error_format.is_some() || opts.format_sd.is_some() {
            cx.diags.error(line, "log-profile с format или sd у глобального журнала не переносится: строки журнала задают секции");
        }
    }

    // Секции defaults разбираем сами по себе, чтобы ошибки в них не терялись,
    // даже если их никто не наследует. Повторы схлопываются в накопителе.
    for (i, s) in sections.iter().enumerate() {
        if s.kind != Kind::Defaults {
            continue;
        }
        let mut body = chain(i, sections, &named, &mut Vec::new(), cx);
        // Of what it inherits only the server settings matter here: `from be:NAME` copies them.
        let own = body.split_off(body.len() - s.body.len());
        body.retain(|d| d.words[0].is("default-server"));
        let own_from = body.len();
        body.extend(own);
        interp::interpret(Kind::Defaults, s.name.clone(), s.line, &body, own_from, cx);
    }

    let caches = extras::caches(sections, cx.diags);
    let mut userlists = extras::userlists(sections, cx.diags);
    let pages = error_pages::error_pages(sections, cx);
    let resolvers = resolvers::build(sections, cx.diags);
    let rings = rings::build(sections, cx.diags);
    rings::check_log_refs(sections, &rings, cx.diags);
    let log_forwards = log_forwards::build(sections, cx);

    let named_checks = routes::health_named::build(sections, cx);
    let stores = certstore::build(sections, cx, bases::of(&globals).key.as_deref());
    let acme = acme::build(sections, cx.diags);
    globals.acme_dns_check = acme.iter().find(|a| a.out.ready_dns).map(|a| a.line);
    let crt_store = certstore::acme_entries(&stores);

    let fastcgi_apps = fcgi::apps(sections, cx.diags);
    let mut proxies: Vec<Proxy> = Vec::new();
    for (i, s) in sections.iter().enumerate() {
        if !matches!(s.kind, Kind::Frontend | Kind::Backend | Kind::Listen) {
            continue;
        }
        let Some(inherited) = inherited_body(i, s, sections, &named, cx) else {
            continue;
        };
        let own_from = inherited.len();
        let body: Vec<&Directive> = inherited.iter().copied().chain(s.body.iter()).collect();
        let mut p = interp::interpret(s.kind, s.name.clone(), s.line, &body, own_from, cx);
        log_profiles::apply(&mut p.logs, &profiles, cx.diags);
        if let Some(line) = p.disabled {
            if p.kind == Kind::Backend {
                // HAProxy keeps a disabled backend in its list, so use_backend and default_backend
                // still find it; with no server started, a request to it gets 503.
                cx.diags.warn(line, "backend помечен disabled: его серверы отключены, запросы получают 503");
                for s in &mut p.servers {
                    s.params.disabled = Some(true);
                }
                proxies.push(p);
                continue;
            }
            cx.diags.warn(line, "секция помечена disabled: пропущена");
            continue;
        }
        proxies.push(p);
    }

    interp::stats::logins(&mut proxies, &mut userlists);
    reject_privileged_ports(&mut proxies, &globals);
    guids::check(&proxies, cx);
    routes::health_named::resolve(&mut proxies, &named_checks, cx);
    certstore::apply(&mut proxies, &stores, &globals, cx);
    bases::apply_ca(&mut proxies, &globals);
    routes::tcp_content::lift(&mut proxies, cx);
    let spoe = spoe::resolve(&mut proxies, env, cx);
    let bandwidth = routes::limits(&mut proxies, cx);
    let mut built = routes::build(&proxies, &caches, userlists, pages, &globals, &resolvers, cx);
    built.spoe = spoe;
    spoe::check_built(&built, cx);
    built.mailers = mailers::build(sections, cx.diags);
    built.peers = peers::build(sections, &stores, &globals, cx);
    peers::unsync(sections, &mut built.stick_tables);
    mailers::check_refs(&built, cx.diags);
    fcgi::check_refs(&built.sites, &fastcgi_apps, cx.diags);
    built.fastcgi_apps = fastcgi_apps;
    built.loggers = loggers;
    built.rings = rings;
    built.log_forwards = log_forwards;
    built.bandwidth = bandwidth;
    for entry in &crt_store {
        if !acme.iter().any(|a| a.name == entry.section) {
            cx.diags.error(entry.line, format!("crt-store: load acme {}: нет секции acme {}", entry.section, entry.section));
        }
    }
    built.acme = acme;
    built.crt_store = crt_store;
    built.cert_options = certstore::cert_options(&stores, &globals);
    built.jwt_certs = certstore::jwt_certs(&stores, &globals);
    built.acme_scheduler = globals.acme_scheduler.as_ref().map(|(v, _)| v.clone());
    acme::check(&built, cx.diags);
    guids::once(&mut built, cx);
    Some(built)
}

const LOW_QUIC_PORTS: &str = "dgram-drop if { src_port lt 1024 }";

/// `harden.reject-privileged-ports.*`: the frontends turn away clients whose source port is below 1024. On QUIC, HAProxy
/// does so without being asked, and says nothing to them: the address may be that of somebody else.
fn reject_privileged_ports(proxies: &mut [Proxy], globals: &GlobalOpts) {
    const LOW_PORT: &str = "reject if { src_port lt 1024 }";
    for p in proxies.iter_mut().filter(|p| p.is_frontend()) {
        let rule = |text: String| interp::TcpRule { text, inherited: false, line: p.line };
        if globals.reject_privileged_tcp == Some(true) && !p.binds.is_empty() {
            let rule = rule(format!("connection {LOW_PORT}"));
            p.tcp_rules.insert(0, rule);
        }
        if globals.reject_privileged_quic != Some(false) && globals.tune.quic.listen != Some(false) && !p.quic.is_empty() {
            let rule = rule(LOW_QUIC_PORTS.to_string());
            p.quic_rules.insert(0, rule);
        }
    }
}

/// Директивы, которые секция наследует из `defaults`: явного `from NAME` или последней
/// анонимной/именованной секции `defaults` выше по файлу. `None` — ссылка на несуществующий
/// `defaults` (ошибка уже выдана).
fn inherited_body<'a>(
    index: usize,
    s: &Section,
    sections: &'a [Section],
    named: &HashMap<&str, usize>,
    cx: &mut Ctx<'_>,
) -> Option<Vec<&'a Directive>> {
    let source = match &s.from {
        Some(name) => match named.get(name.as_str()) {
            Some(&j) => Some(j),
            None => {
                cx.diags
                    .error(s.line, format!("defaults \"{name}\" не найден"));
                return None;
            }
        },
        None => sections[..index]
            .iter()
            .rposition(|d| d.kind == Kind::Defaults),
    };
    Some(match source {
        Some(j) => chain(j, sections, named, &mut Vec::new(), cx),
        None => Vec::new(),
    })
}

/// Цепочка `defaults`: сначала то, что унаследовано через `from`, затем собственные строки.
fn chain<'a>(
    index: usize,
    sections: &'a [Section],
    named: &HashMap<&str, usize>,
    visiting: &mut Vec<usize>,
    cx: &mut Ctx<'_>,
) -> Vec<&'a Directive> {
    if visiting.contains(&index) {
        cx.diags.error(
            sections[index].line,
            "циклическое наследование секций defaults через from",
        );
        return Vec::new();
    }
    visiting.push(index);
    let d = &sections[index];
    let mut out: Vec<&Directive> = match &d.from {
        Some(name) => match named.get(name.as_str()) {
            Some(&j) => chain(j, sections, named, visiting, cx),
            None => {
                cx.diags.error(d.line, format!("defaults \"{name}\" не найден"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    out.extend(d.body.iter());
    visiting.pop();
    out
}

fn global_directive(d: &Directive, cx: &mut Ctx<'_>, globals: &mut GlobalOpts) {
    let kw = d.words[0].text.as_str();
    let args = &d.words[1..];
    if interp::h1_case::global(kw, args, d.line, cx) {
        return;
    }
    let known = [
        interp::global_opt,
        interp::global_place,
        interp::global_run,
        interp::global_stop,
        interp::global_process,
        interp::global_tune,
        interp::global_vars,
        interp::global_http_codes,
        interp::quic::global,
        bases::global,
    ];
    if known.iter().any(|takes| takes(globals, kw, args, d.line, cx)) {
        return;
    }
    if kw.starts_with("wurfl-") {
        cx.diags.warn(
            d.line,
            format!(
                "директива \"{kw}\" не переносится: определение устройств задаётся вне UniProxy"
            ),
        );
        return;
    }
    match kw {
        "ssl-load-extra-files" => return certstore::extra_files(d, cx),
        "ssl-load-extra-del-ext" => {
            if d.words.len() > 1 {
                cx.diags.error(d.line, "ssl-load-extra-del-ext: без аргументов");
            }
            globals.key_del_ext = true;
            return;
        }
        "issuers-chain-path" => {
            match &d.words[1..] {
                [dir] => globals.issuers = Some(dir.text.clone()),
                _ => cx.diags.error(d.line, "issuers-chain-path: нужен один каталог"),
            }
            return;
        }
        _ => {}
    }
    if interp::ocsp::global(kw, args, d.line, cx) || interp::tls_defaults::global(kw, args, d.line, cx) {
        return;
    }
    if kw.starts_with("tune.") || kw.starts_with("ssl-default-") || kw.starts_with("ssl-dh-") {
        cx.diags.warn(
            d.line,
            format!(
                "директива \"{kw}\" не переносится: TLS и тюнинг задаются умолчаниями UniProxy"
            ),
        );
        return;
    }
    match kw {
        "daemon"
        | "pidfile"
        | "nbthread"
        | "nbproc"
        | "stats"
        | "prealloc-fd"
        | "no-memory-trimming"
        | "master-worker"
        | "grace"
        | "setcap"
        | "numa-cpu-mapping"
        | "cpu-map"
        | "expose-experimental-directives" => {
            cx.diags.warn(
                d.line,
                format!("директива \"{kw}\" не переносится: на поведение маршрутов не влияет"),
            );
        }
        // Verification of backends is on by default in UniProxy; `required` is that default.
        "ssl-server-verify" => match args {
            [v] if v.is("required") => {}
            [v] if v.is("none") => cx.diags.warn(
                d.line,
                "ssl-server-verify none не переносится: UniProxy проверяет сертификаты серверов по умолчанию, и соединения с непроверенными сертификатами не пойдут",
            ),
            _ => cx.diags.error(d.line, "ssl-server-verify: нужно none или required"),
        },
        "crt-base" => certstore::global_crt_base(d, cx, globals),
        "acme.scheduler" => match args {
            [v] if v.is("auto") || v.is("off") => globals.acme_scheduler = Some((v.text.clone(), d.line)),
            _ => cx.diags.error(d.line, "acme.scheduler: нужно auto или off"),
        },
        "server-state-base" | "server-state-file" => server_state::global(d, cx, globals),
        "stats-file" => stats_file::global(d, cx, globals),
        // Read by the `peers` sections, which name the member that is this machine.
        "localpeer" => {}
        "lua-load"
        | "lua-load-per-thread"
        | "external-check" => {
            cx.diags.error(d.line, format!("глобальная директива \"{kw}\" меняет пути, окружение или выполняет код: не переносится"));
        }
        other => cx.diags.error(
            d.line,
            format!("неизвестная глобальная директива \"{other}\""),
        ),
    }
}
