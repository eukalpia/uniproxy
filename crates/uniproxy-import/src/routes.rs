//! Превращение разобранных секций в модель UniProxy: сайты с маршрутами и TCP-листенеры.
//!
//! Правила порядка HAProxy: сначала `http-request redirect` фронтенда, затем `use_backend` по порядку,
//! затем `default_backend` последним. Каждый сайт получает маршруты из всех правил, которые
//! касаются его хоста (правила без хоста касаются всех сайтов фронтенда).

use crate::cond::{self, Dnf, Prim};
use crate::diag::Diags;
use crate::extras::{CacheDef, SRC_FILE};
use crate::interp::{
    AclDef, CacheRef, Check, CondSrc, Ctx, HttpAction, HttpRule, Mode, Proxy, Server, TrackKey,
};
use crate::sections::Kind;
use crate::time::format_ms;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{
    Action, Address, Backend, Balance, ByteSize, Compress, CompressAlgo, HeaderRules, HealthCheck,
    Matcher, NamedText, PathMatch, Period, Proxy as ProxyOut, ProxyProtocol, RateKey, RateLimit,
    Redirect, Route, RuleText, Site, SiteCache, TcpListener, TcpTimeouts, Timeouts, TlsMode,
    UserlistDef,
};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_rules::{Phase, Pos, RuleSet};

/// Итог построения: адреса listener-ов, сайты и TCP-листенеры.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub http: Address,
    pub https: Address,
    pub sites: Vec<Site>,
    pub tcp: Vec<TcpListener>,
    pub userlists: Vec<UserlistDef>,
}

pub fn build(
    proxies: &[Proxy],
    caches: &HashMap<String, CacheDef>,
    userlists: Vec<UserlistDef>,
    cx: &mut Ctx<'_>,
) -> Built {
    let lists: HashSet<String> = userlists.iter().map(|u| u.name.clone()).collect();
    let backends: HashMap<&str, &Proxy> = proxies
        .iter()
        .filter(|p| p.is_backend())
        .filter_map(|p| p.name.as_deref().map(|n| (n, p)))
        .collect();

    let mut http: Option<(Address, usize)> = None;
    let mut https: Option<(Address, usize)> = None;
    let mut sites: Vec<Site> = Vec::new();
    let mut site_line: HashMap<String, usize> = HashMap::new();
    let mut tcp: Vec<TcpListener> = Vec::new();

    for p in proxies.iter().filter(|p| p.is_frontend()) {
        match p.mode {
            Mode::Http => {
                for b in &p.binds {
                    let slot = if b.ssl { &mut https } else { &mut http };
                    let label = if b.ssl { "HTTPS" } else { "HTTP" };
                    match slot {
                        None => *slot = Some((b.addr.clone(), b.line)),
                        Some((addr, _)) if *addr == b.addr => {}
                        Some((addr, first)) => {
                            let msg = format!(
                                "несколько {label}-адресов не переносится: UniProxy слушает один адрес {label} (уже {}, строка {first})",
                                addr_text(addr)
                            );
                            cx.diags.error(b.line, msg);
                        }
                    }
                }
                for (site, line) in http_frontend(p, &backends, caches, &lists, cx) {
                    if let Some(first) = site_line.get(&site.host) {
                        let msg = format!(
                            "хост {} уже обслуживается фронтендом на строке {first}: UniProxy держит один набор маршрутов на хост",
                            site.host
                        );
                        cx.diags.error(line, msg);
                        continue;
                    }
                    site_line.insert(site.host.clone(), line);
                    sites.push(site);
                }
            }
            Mode::Tcp => tcp.extend(tcp_frontend(p, &backends, &lists, cx)),
        }
    }

    let http_addr = match http {
        Some((a, _)) => a,
        None => {
            cx.diags.warn(0, "UniProxy всегда открывает HTTP на :80: в конфиге нет HTTP-bind на этом порту, формат не умеет его отключить — закройте порт файрволом");
            Address::Any { port: 80 }
        }
    };
    let https_addr = match https {
        Some((a, _)) => a,
        None => {
            cx.diags.warn(0, "UniProxy всегда открывает HTTPS на :443: в конфиге нет TLS-bind, формат не умеет его отключить — закройте порт файрволом");
            Address::Any { port: 443 }
        }
    };

    Built {
        http: http_addr,
        https: https_addr,
        sites,
        tcp,
        userlists,
    }
}

fn addr_text(a: &Address) -> String {
    match a {
        Address::Any { port } => format!(":{port}"),
        Address::Ip(sa) => sa.to_string(),
        Address::Name { host, port } => format!("{host}:{port}"),
        Address::Unix(path) => format!("unix:{}", path.display()),
    }
}

/// Цель маршрутизации по умолчанию: `default_backend`, а для `listen` — сам себя.
fn default_target(p: &Proxy) -> Option<(String, usize)> {
    if let Some(d) = &p.default_backend {
        return Some(d.clone());
    }
    if p.kind == crate::sections::Kind::Listen && !p.servers.is_empty() {
        return p.name.clone().map(|n| (n, p.line));
    }
    None
}

/// Один вариант маршрутизации фронтенда до раскрытия по сайтам.
struct Alt {
    dnf: Dnf,
    action: AltAction,
    line: usize,
}

enum AltAction {
    Redirect { to: String, code: u16 },
    Use(String),
}

/// Текст правила, которое уйдёт в `http_request` / `http_response` сайта или маршрута.
fn rule_text(text: &str, line: usize) -> RuleText {
    RuleText {
        text: text.to_string(),
        file: SRC_FILE.to_string(),
        line,
        col: 1,
    }
}

/// Правило `deny` с условием `sc_http_req_rate` (его переводит `rate_of`), а не «как есть».
fn is_rate(r: &HttpRule, acls: &[AclDef]) -> bool {
    match (&r.action, &r.cond) {
        (HttpAction::Deny { .. }, CondSrc::Words(words, _)) => {
            r.frontend && cond::deny_threshold(words, acls).is_ok()
        }
        _ => false,
    }
}

/// Правила одной стороны (`response` — для ответа), которые переносятся как есть, в порядке.
fn verbatim_texts(rules: &[&HttpRule], acls: &[AclDef], response: bool) -> Vec<RuleText> {
    rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::Verbatim {
                response: rsp,
                text,
            } if *rsp == response => Some(rule_text(text, r.line)),
            HttpAction::Deny { text } if !response && !is_rate(r, acls) => {
                Some(rule_text(text, r.line))
            }
            _ => None,
        })
        .collect()
}

/// Есть ли в тексте правила слово `name` (без учёта регистра): признак, что правило трогает заголовок.
fn mentions(text: &str, name: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|t| t.eq_ignore_ascii_case(name))
}

/// Порядок `set-header` / `del-header` относительно правил, которые переносятся как есть. Нативные
/// заголовки UniProxy применяет к запросу после правил; если правило раньше трогает тот же заголовок,
/// порядок совпадает. Если правило стоит после и трогает заголовок — порядок не сохранить: ошибка.
fn header_order(rules: &[&HttpRule], cx: &mut Ctx<'_>) {
    let mut native: Vec<&str> = Vec::new();
    for r in rules {
        match &r.action {
            HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
                native.push(name)
            }
            HttpAction::Verbatim { text, .. } | HttpAction::Deny { text } => {
                if let Some(h) = native.iter().find(|h| mentions(text, h)) {
                    cx.diags.error(
                        r.line,
                        format!("правило трогает заголовок {h}, который выше задан set-header/del-header: UniProxy применяет их в другом порядке"),
                    );
                }
            }
            HttpAction::Redirect { .. } => {}
        }
    }
}

/// Условие правила, разобранное без вывода диагностик: `None`, если нативно не переводится.
fn silent_dnf(cond: &CondSrc, p: &Proxy, cx: &Ctx<'_>) -> Option<Dnf> {
    let mut tmp = Diags::new();
    let mut tcx = Ctx {
        diags: &mut tmp,
        base_dir: cx.base_dir,
    };
    let dnf = rule_dnf(cond, p, &mut tcx)?;
    if tmp.has_errors() { None } else { Some(dnf) }
}

/// ACL, которые нужны правилам сайта: строки `acl` фронтенда и бэкендов маршрутов, на которые
/// ссылаются перенесённые правила. Одно имя — одно условие: разные тела с одним именем — ошибка.
fn select_acls(texts: &[&str], sources: &[&[AclDef]], cx: &mut Ctx<'_>) -> Vec<NamedText> {
    let refs: HashSet<&str> = texts
        .iter()
        .flat_map(|t| {
            t.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        })
        .filter(|t| !t.is_empty())
        .collect();
    let all: Vec<&AclDef> = sources.iter().flat_map(|s| s.iter()).collect();
    let mut out = Vec::new();
    let mut done: HashSet<&str> = HashSet::new();
    for def in &all {
        if !refs.contains(def.name.as_str()) || !done.insert(def.name.as_str()) {
            continue;
        }
        let mut bodies: Vec<&AclDef> = Vec::new();
        for d in all.iter().filter(|d| d.name == def.name) {
            if !bodies.iter().any(|b| b.body == d.body) {
                bodies.push(d);
            }
        }
        if let [_, second, ..] = bodies.as_slice() {
            cx.diags.error(
                second.line,
                format!("acl {}: строки с одним именем и разным условием дают OR, а UniProxy держит одно условие на имя", def.name),
            );
            continue;
        }
        out.push(NamedText {
            name: def.name.clone(),
            body: rule_text(&def.body, def.line),
        });
    }
    out
}

/// Сжатие сайта из `compression` фронтенда и его бэкендов. Сайт сжимает одинаково.
fn site_compress(front: &Proxy, backs: &[&Proxy], cx: &mut Ctx<'_>) -> Option<Compress> {
    let mut found: Vec<(Compress, usize, bool)> = Vec::new();
    let sources: Vec<(&Proxy, bool)> = std::iter::once((front, true))
        .chain(backs.iter().map(|b| (*b, false)))
        .collect();
    for (p, from_front) in &sources {
        if p.compress_algos.is_none() && p.compress_types.is_none() {
            continue;
        }
        let line = p
            .compress_algos
            .as_ref()
            .or(p.compress_types.as_ref())
            .map_or(p.line, |(_, l)| *l);
        let algorithms: Vec<CompressAlgo> = match &p.compress_algos {
            Some((names, _)) => names
                .iter()
                .filter_map(|n| match n.as_str() {
                    "gzip" => Some(CompressAlgo::Gzip),
                    "deflate" => Some(CompressAlgo::Deflate),
                    "br" => Some(CompressAlgo::Brotli),
                    _ => None,
                })
                .collect(),
            None => {
                cx.diags.warn(line, "compression type без algo: сжатие с алгоритмами UniProxy по умолчанию (br, gzip)");
                vec![CompressAlgo::Brotli, CompressAlgo::Gzip]
            }
        };
        if algorithms.is_empty() {
            continue;
        }
        let types = p
            .compress_types
            .as_ref()
            .map(|(t, _)| t.clone())
            .unwrap_or_default();
        found.push((
            Compress {
                algorithms,
                types,
                min_size: ByteSize(1024),
                level: None,
            },
            line,
            *from_front,
        ));
    }
    let (first, _, _) = found.first()?.clone();
    if let Some((_, line, _)) = found.iter().find(|(c, _, _)| *c != first) {
        cx.diags.error(
            *line,
            "сжатие на фронтенде и бэкендах сайта задано по-разному: UniProxy задаёт одно сжатие на сайт",
        );
    }
    if let Some((_, line, _)) = found.iter().find(|(_, _, front)| !front)
        && backs
            .iter()
            .any(|b| b.compress_algos.is_none() && b.compress_types.is_none())
    {
        cx.diags.warn(
            *line,
            "сжатие бэкенда применяется ко всем маршрутам сайта: UniProxy задаёт сжатие на сайт",
        );
    }
    Some(first)
}

/// Кеш сайта из `cache-use` / `cache-store` фронтенда и бэкендов. Одна секция на сайт.
fn site_cache(
    front: &Proxy,
    backs: &[&Proxy],
    caches: &HashMap<String, CacheDef>,
    cx: &mut Ctx<'_>,
) -> Option<SiteCache> {
    let refs: Vec<&CacheRef> = front
        .cache_refs
        .iter()
        .chain(backs.iter().flat_map(|b| b.cache_refs.iter()))
        .collect();
    let first = refs.first()?;
    if let Some(other) = refs.iter().find(|r| r.name != first.name) {
        cx.diags.error(
            other.line,
            format!(
                "на сайте может быть одна секция cache: здесь {} и {}",
                first.name, other.name
            ),
        );
        return None;
    }
    let Some(def) = caches.get(&first.name) else {
        cx.diags.error(
            first.line,
            format!("секция cache \"{}\" не найдена", first.name),
        );
        return None;
    };
    cx.diags.warn(
        first.line,
        "UniProxy кеширует все GET и HEAD сайта, а не выбранные запросы: cache-use / cache-store заменены кешем сайта",
    );
    Some(SiteCache {
        size: ByteSize(def.size),
        max_object: ByteSize(def.max_object),
        max_age: def.max_age,
        vary: def.vary,
    })
}

/// Проверка правил тем же путём, что сервис: ACL собираются `AclSet`, правила `RuleSet::parse`.
/// Ошибка идёт с номером строки haproxy.cfg (он же — номер строки правила в `RuleText`).
fn validate_site(site: &Site, lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    let mut acls = AclSet::new();
    if let Some(d) = cx.base_dir {
        acls = acls.with_base_dir(d);
    }
    for a in &site.acls {
        if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
            cx.diags
                .error(a.body.line, format!("acl {}: {}", a.name, e.message));
        }
    }
    check_rules(&site.http_request, Phase::Request, &acls, cx);
    check_rules(&site.http_response, Phase::Response, &acls, cx);
    for r in &site.routes {
        check_rules(&r.http_request, Phase::Request, &acls, cx);
        check_rules(&r.http_response, Phase::Response, &acls, cx);
    }
    for a in &site.acls {
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    let all_rules = site.http_request.iter().chain(&site.http_response).chain(
        site.routes
            .iter()
            .flat_map(|r| r.http_request.iter().chain(&r.http_response)),
    );
    for r in all_rules {
        check_auth(&r.text, r.line, lists, cx);
    }
}

fn check_rules(texts: &[RuleText], phase: Phase, acls: &AclSet, cx: &mut Ctx<'_>) {
    if texts.is_empty() {
        return;
    }
    let lines: Vec<(&str, Pos)> = texts
        .iter()
        .map(|t| {
            (
                t.text.as_str(),
                Pos {
                    file: t.file.clone(),
                    line: t.line as u32,
                },
            )
        })
        .collect();
    if let Err(errs) = RuleSet::parse(&lines, acls, phase) {
        for e in errs {
            let text = texts
                .iter()
                .find(|t| t.line as u32 == e.pos.line)
                .map_or("", |t| t.text.as_str());
            cx.diags.error(
                e.pos.line as usize,
                format!("правило «{text}» не принимает UniProxy: {}", e.message),
            );
        }
    }
}

/// `http_auth(<список>)` должен ссылаться на объявленную секцию `userlist`.
fn check_auth(text: &str, line: usize, lists: &HashSet<String>, cx: &mut Ctx<'_>) {
    let mut rest = text;
    while let Some(i) = rest.find("http_auth") {
        rest = &rest[i + "http_auth".len()..];
        let after = rest.strip_prefix("_group").unwrap_or(rest);
        if let Some(args) = after.strip_prefix('(')
            && let Some(end) = args.find(')')
        {
            let name = args[..end].trim();
            if !lists.contains(name) {
                cx.diags
                    .error(line, format!("секция userlist \"{name}\" не найдена"));
            }
        }
    }
}

/// Разбор сообщения вида `haproxy.cfg:N: текст` или `haproxy.cfg:N, byte K: текст` в (строка, текст).
pub(crate) fn locate(msg: &str) -> (usize, String) {
    let prefix = format!("{SRC_FILE}:");
    let Some(rest) = msg.strip_prefix(&prefix) else {
        return (0, msg.to_string());
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let Ok(line) = digits.parse::<usize>() else {
        return (0, msg.to_string());
    };
    let mut tail = &rest[digits.len()..];
    if let Some(t) = tail.strip_prefix(", byte ") {
        tail = t.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    (line, tail.strip_prefix(": ").unwrap_or(tail).to_string())
}

/// Части маршрута, построенные из бэкенда.
struct Parts {
    proxy: ProxyOut,
    headers: HeaderRules,
    req: Vec<RuleText>,
    resp: Vec<RuleText>,
}

fn http_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    caches: &HashMap<String, CacheDef>,
    lists: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<(Site, usize)> {
    if p.binds.is_empty() {
        cx.diags.warn(p.line, "фронтенд без bind: сайты не созданы");
        return Vec::new();
    }
    if let Some(b) = p.binds.iter().find(|b| b.accept_proxy) {
        cx.diags.error(b.line, "accept-proxy в HTTP-фронтенде не переносится: PROXY-заголовок поддержан только для TCP");
        return Vec::new();
    }
    if let Some(r) = p.tcp_rules.iter().find(|r| !r.inherited) {
        cx.diags.error(r.line, "tcp-request в HTTP-фронтенде не переносится: UniProxy принимает соединения в TCP-листенере");
        return Vec::new();
    }

    let tls = match tls_of(p, cx) {
        Some(t) => t,
        None => return Vec::new(),
    };

    let rate = match rate_of(p, cx) {
        Some(r) => r,
        None => return Vec::new(),
    };

    let front_rules: Vec<&HttpRule> = p.http_rules.iter().filter(|r| r.frontend).collect();
    header_order(&front_rules, cx);

    let mut alts: Vec<Alt> = Vec::new();
    let mut site_req: Vec<RuleText> = Vec::new();
    let mut site_resp: Vec<RuleText> = Vec::new();
    // Нативный redirect — маршрут, а он выбирается после правил сайта. Правило «как есть» после
    // него уже не стоит на своём месте: см. проверку ниже.
    let mut native_redirect: Option<usize> = None;
    let mut push_req = |text: &str,
                        line: usize,
                        native_redirect: Option<usize>,
                        cx: &mut Ctx<'_>| {
        if native_redirect.is_some() {
            cx.diags.error(line, "правило стоит после redirect (location), который переносится маршрутом: UniProxy выполняет правила сайта раньше редиректа, порядок не сохранить");
        }
        site_req.push(rule_text(text, line));
    };
    // Сначала все http-request redirect фронтенда, затем use_backend, затем default.
    for rule in &front_rules {
        match &rule.action {
            HttpAction::Redirect { to, code, text } => match silent_dnf(&rule.cond, p, cx) {
                Some(dnf) => {
                    native_redirect.get_or_insert(rule.line);
                    alts.push(Alt {
                        dnf,
                        action: AltAction::Redirect {
                            to: to.clone(),
                            code: *code,
                        },
                        line: rule.line,
                    });
                }
                None => push_req(text, rule.line, native_redirect, cx),
            },
            HttpAction::Verbatim {
                response: true,
                text,
            } => {
                site_resp.push(rule_text(text, rule.line));
            }
            HttpAction::Verbatim {
                response: false,
                text,
            } => push_req(text, rule.line, native_redirect, cx),
            HttpAction::Deny { text } => {
                if !is_rate(rule, &p.acls) {
                    push_req(text, rule.line, native_redirect, cx);
                }
            }
            HttpAction::SetHeader { .. } | HttpAction::DelHeader { .. } => {}
        }
    }
    for u in &p.uses {
        if let Some(dnf) = rule_dnf(&u.cond, p, cx) {
            alts.push(Alt {
                dnf,
                action: AltAction::Use(u.backend.clone()),
                line: u.line,
            });
        }
    }
    if let Some((name, line)) = default_target(p) {
        alts.push(Alt {
            dnf: vec![Vec::new()],
            action: AltAction::Use(name),
            line,
        });
    }

    if alts.is_empty() {
        cx.diags.warn(
            p.line,
            "фронтенд без правил маршрутизации: сайты не созданы",
        );
        return Vec::new();
    }

    // Хосты в порядке первого появления.
    let mut hosts: Vec<(String, usize)> = Vec::new();
    for alt in &alts {
        for set in &alt.dnf {
            if let Some(h) = host_of(set)
                && !hosts.iter().any(|(x, _)| x == h)
            {
                hosts.push((h.to_string(), alt.line));
            }
        }
    }
    if hosts.is_empty() {
        cx.diags.error(
            p.line,
            "во фронтенде нет правил по имени хоста (acl с hdr(host) или use_backend if ...): UniProxy маршрутизирует по Host",
        );
        return Vec::new();
    }

    if let Some((name, line)) = &p.default_backend {
        cx.diags.warn(
            *line,
            format!(
                "default_backend {name}: хосты, которых нет в правилах фронтенда, не обслуживаются: у UniProxy нет сайта по умолчанию"
            ),
        );
    }

    let headers_front = frontend_header_rules(p);
    let mut sites = Vec::new();
    for (host, host_line) in &hosts {
        let mut routes: Vec<Route> = Vec::new();
        let mut used: Vec<&Proxy> = Vec::new();
        for alt in &alts {
            for set in &alt.dnf {
                if host_of(set).is_some_and(|h| h != host) {
                    continue;
                }
                let matcher = matcher_of(set);
                let route = match &alt.action {
                    AltAction::Redirect { to, code } => Some(Route {
                        matcher,
                        action: Action::Redirect(Redirect {
                            to: to.clone(),
                            code: *code,
                        }),
                        headers: HeaderRules::default(),
                        response_headers: HeaderRules::default(),
                        http_request: Vec::new(),
                        http_response: Vec::new(),
                        http_after_response: Vec::new(),
                    }),
                    AltAction::Use(name) => {
                        proxy_route(p, name, alt.line, backends, &headers_front, cx).map(|parts| {
                            if let Some(b) = backends.get(name.as_str())
                                && !used.iter().any(|u| std::ptr::eq(*u, *b))
                            {
                                used.push(b);
                            }
                            Route {
                                matcher,
                                action: Action::Proxy(parts.proxy),
                                headers: parts.headers,
                                response_headers: HeaderRules::default(),
                                http_request: parts.req,
                                http_response: parts.resp,
                                http_after_response: Vec::new(),
                            }
                        })
                    }
                };
                if let Some(route) = route
                    && !routes.contains(&route)
                {
                    routes.push(route);
                }
            }
        }
        if routes.is_empty() {
            continue;
        }

        // Нативные set-header/del-header фронтенда UniProxy применяет после всех правил, а HAProxy — до
        // правил бэкенда: правило бэкенда, которое трогает такой заголовок, даст другой результат.
        let front_native: Vec<&str> = front_rules
            .iter()
            .filter_map(|r| match &r.action {
                HttpAction::SetHeader { name, .. } | HttpAction::DelHeader { name } => {
                    Some(name.as_str())
                }
                _ => None,
            })
            .collect();
        for b in &used {
            for r in b.http_rules.iter().filter(|r| !r.frontend) {
                if let HttpAction::Verbatim {
                    text,
                    response: false,
                }
                | HttpAction::Deny { text } = &r.action
                    && let Some(h) = front_native.iter().find(|h| mentions(text, h))
                {
                    cx.diags.error(
                        r.line,
                        format!("правило бэкенда трогает заголовок {h}, который задан set-header/del-header фронтенда: UniProxy применяет его после правил бэкенда, порядок не сохранить"),
                    );
                }
            }
        }

        let texts: Vec<&str> = site_req
            .iter()
            .chain(&site_resp)
            .chain(
                routes
                    .iter()
                    .flat_map(|r| r.http_request.iter().chain(&r.http_response)),
            )
            .map(|r| r.text.as_str())
            .collect();
        let mut sources: Vec<&[AclDef]> = vec![&p.acls];
        sources.extend(used.iter().map(|b| b.acls.as_slice()));
        let acls = select_acls(&texts, &sources, cx);
        let compress = site_compress(p, &used, cx);
        let cache = site_cache(p, &used, caches, cx);
        let site = Site {
            host: host.clone(),
            tls: tls.clone(),
            rate_limit: rate.clone(),
            routes,
            // HAProxy never redirects HTTP to HTTPS on its own; keep that behaviour.
            http: uniproxy_config::model::HttpMode::Serve,
            response_headers: HeaderRules::default(),
            acls,
            http_request: site_req.clone(),
            http_response: site_resp.clone(),
            http_after_response: Vec::new(),
            tarpit: tarpit_of(p),
            errorfiles: None,
            errors: Vec::new(),
            unique_id: None,
            captures: Default::default(),
            options: Default::default(),
            compress,
            cache,
            client_auth: None,
        };
        validate_site(&site, lists, cx);
        sites.push((site, *host_line));
    }

    if rate.is_some() && sites.len() > 1 {
        let line = p
            .http_rules
            .iter()
            .find(|r| matches!(r.action, HttpAction::Deny { .. }))
            .map(|r| r.line)
            .unwrap_or(p.line);
        cx.diags.error(
            line,
            format!(
                "лимит частоты на фронтенде с {} сайтами не переносится: в HAProxy счётчик общий для всех хостов, в UniProxy лимит задаётся на сайт",
                sites.len()
            ),
        );
        return Vec::new();
    }
    sites
}

fn host_of(set: &[Prim]) -> Option<&str> {
    set.iter().find_map(|p| match p {
        Prim::Host(h) => Some(h.as_str()),
        _ => None,
    })
}

fn matcher_of(set: &[Prim]) -> Matcher {
    let mut path = PathMatch::Prefix(String::new());
    let mut methods = Vec::new();
    let mut headers = Vec::new();
    for p in set {
        match p {
            Prim::Host(_) => {}
            Prim::Path(pm) => path = pm.clone(),
            Prim::Method(ms) => methods = ms.clone(),
            Prim::Header(n, vm) => headers.push((n.clone(), vm.clone())),
        }
    }
    Matcher {
        path,
        methods,
        headers,
        query: Vec::new(),
    }
}

fn rule_dnf(cond: &CondSrc, p: &Proxy, cx: &mut Ctx<'_>) -> Option<Dnf> {
    match cond {
        CondSrc::Always => Some(vec![Vec::new()]),
        CondSrc::Words(words, line) => cond::resolve(words, &p.acls, cx, *line),
        CondSrc::Prims(dnf, _) => Some(dnf.clone()),
    }
}

fn tls_of(p: &Proxy, cx: &mut Ctx<'_>) -> Option<TlsMode> {
    let ssl: Vec<_> = p.binds.iter().filter(|b| b.ssl).collect();
    let Some(first) = ssl.first() else {
        return Some(TlsMode::Off);
    };
    let crt = first.crt.clone()?;
    for b in &ssl {
        if b.crt.as_deref() != Some(crt.as_str()) {
            cx.diags.error(
                b.line,
                "у фронтенда разные сертификаты: UniProxy берёт один сертификат на фронтенд",
            );
            return None;
        }
    }
    cx.diags.warn(
        first.line,
        format!("сертификат и ключ взяты из одного PEM-файла {crt}: проверьте, что UniProxy принимает такой файл"),
    );
    Some(TlsMode::Manual {
        cert: crt.clone().into(),
        key: crt.into(),
    })
}

/// Лимит частоты из `track-sc0` и `http-request deny if { sc_http_req_rate(0) gt N }`.
fn rate_of(p: &Proxy, cx: &mut Ctx<'_>) -> Option<Option<RateLimit>> {
    let denies: Vec<&HttpRule> = p
        .http_rules
        .iter()
        .filter(|r| is_rate(r, &p.acls))
        .collect();
    let Some(deny) = denies.first() else {
        if p.track_sc0.is_some() {
            let line = p.track_sc0.as_ref().map(|t| t.line).unwrap_or(p.line);
            cx.diags.warn(
                line,
                "track-sc0 без правила deny: счётчик ни на что не влияет, не переносится",
            );
        }
        return Some(None);
    };
    if denies.len() > 1 {
        cx.diags.error(denies[1].line, "несколько правил лимита на фронтенде не переносятся: UniProxy задаёт один лимит на сайт");
        return None;
    }
    let CondSrc::Words(words, line) = &deny.cond else {
        cx.diags.error(deny.line, "deny без условия не переносится");
        return None;
    };
    let (threshold, ge) = match cond::deny_threshold(words, &p.acls) {
        Ok(v) => v,
        Err(msg) => {
            cx.diags.error(*line, msg);
            return None;
        }
    };
    let Some(track) = &p.track_sc0 else {
        cx.diags
            .error(*line, "deny по счётчику без track-sc0 не переносится");
        return None;
    };
    if track.table.is_some() {
        cx.diags.error(
            track.line,
            "именованные stick-таблицы (table) не поддерживаются",
        );
        return None;
    }
    let [table] = p.stick_tables.as_slice() else {
        cx.diags.error(
            track.line,
            "для track-sc0 нужна ровно одна stick-table в секции",
        );
        return None;
    };
    let key = match &track.key {
        TrackKey::Src => {
            if !matches!(table.ttype.as_str(), "ip" | "ipv6") {
                cx.diags.error(
                    table.line,
                    format!(
                        "track-sc0 src требует stick-table type ip, а не {}",
                        table.ttype
                    ),
                );
                return None;
            }
            RateKey::Ip
        }
        TrackKey::Header(name) => {
            if table.ttype != "string" {
                cx.diags.error(
                    table.line,
                    format!("track-sc0 hdr({name}) требует stick-table type string"),
                );
                return None;
            }
            RateKey::Header(name.clone())
        }
    };
    let Some(window) = table.store.iter().find_map(|s| {
        s.strip_prefix("http_req_rate(")
            .and_then(|r| r.strip_suffix(')'))
    }) else {
        cx.diags.error(
            table.line,
            "stick-table должна хранить http_req_rate(период)",
        );
        return None;
    };
    let window_ms = match crate::time::parse_ms(window) {
        Ok(ms) => ms,
        Err(e) => {
            cx.diags.error(table.line, format!("http_req_rate: {e}"));
            return None;
        }
    };
    // Порог `gt N` разрешает N запросов за период, `ge N` — N-1.
    let allowed = if ge {
        threshold.checked_sub(1)
    } else {
        Some(threshold)
    };
    let Some(allowed) = allowed.filter(|a| *a > 0) else {
        cx.diags
            .error(*line, "лимит 0 запросов (полный запрет) не переносится");
        return None;
    };
    Some(Some(rate_limit(allowed, window_ms, key, *line, cx)?))
}

/// Пересчёт «A запросов за W мс» в `N/s|m|h`. Точное значение, если оно существует;
/// иначе округление вниз до запросов в минуту с предупреждением.
/// Арифметика в `u128`: порог из конфига может быть любым `u64`.
fn rate_limit(
    allowed: u64,
    window_ms: u64,
    key: RateKey,
    line: usize,
    cx: &mut Ctx<'_>,
) -> Option<RateLimit> {
    let allowed = u128::from(allowed);
    let window = u128::from(window_ms);
    let max = u128::from(u32::MAX);
    let units = [
        (Period::Second, 1_000u128),
        (Period::Minute, 60_000),
        (Period::Hour, 3_600_000),
    ];
    for (period, unit_ms) in units {
        let num = allowed * unit_ms;
        if num.is_multiple_of(window) {
            let count = num / window;
            if (1..=max).contains(&count) {
                return Some(RateLimit {
                    count: count as u32,
                    period,
                    key,
                });
            }
        }
    }
    let per_minute = allowed * 60_000 / window;
    if (1..=max).contains(&per_minute) {
        cx.diags.warn(
            line,
            format!(
                "лимит {allowed} запросов за {} переносится округлённо вниз до {per_minute}/m: точного эквивалента нет",
                format_ms(window_ms)
            ),
        );
        return Some(RateLimit {
            count: per_minute as u32,
            period: Period::Minute,
            key,
        });
    }
    let per_hour = allowed * 3_600_000 / window;
    if (1..=max).contains(&per_hour) {
        cx.diags.warn(
            line,
            format!("лимит переносится округлённо вниз до {per_hour}/h: точного эквивалента нет"),
        );
        return Some(RateLimit {
            count: per_hour as u32,
            period: Period::Hour,
            key,
        });
    }
    cx.diags.error(
        line,
        "лимит вне диапазона UniProxy (от 1 запроса в час до 4294967295 в секунду)",
    );
    None
}

/// Заголовки фронтенда (`set-header`, `del-header`), свёрнутые в итоговое состояние по имени.
fn frontend_header_rules(p: &Proxy) -> Vec<(String, Option<String>)> {
    collapse(p.http_rules.iter().filter(|r| r.frontend))
}

fn backend_header_rules(p: &Proxy) -> Vec<(String, Option<String>)> {
    collapse(p.http_rules.iter().filter(|r| !r.frontend))
}

/// `None` — удалить заголовок, `Some(v)` — задать. Порядок правил важен: последнее побеждает.
fn collapse<'a>(rules: impl Iterator<Item = &'a HttpRule>) -> Vec<(String, Option<String>)> {
    let mut state: Vec<(String, Option<String>)> = Vec::new();
    for r in rules {
        let (name, value) = match &r.action {
            HttpAction::SetHeader { name, value } => (name, Some(value.clone())),
            HttpAction::DelHeader { name } => (name, None),
            _ => continue,
        };
        match state.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = value,
            None => state.push((name.clone(), value)),
        }
    }
    state
}

fn headers_from(
    front: &[(String, Option<String>)],
    back: &[(String, Option<String>)],
) -> HeaderRules {
    let mut state: Vec<(String, Option<String>)> = front.to_vec();
    for (name, value) in back {
        match state.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = value.clone(),
            None => state.push((name.clone(), value.clone())),
        }
    }
    let mut rules = HeaderRules::default();
    for (name, value) in state {
        match value {
            Some(v) => rules.set.push((name, v)),
            None => rules.remove.push(name),
        }
    }
    rules
}

/// Маршрут на бэкенд `name` из фронтенда `front` (HTTP).
fn proxy_route(
    front: &Proxy,
    name: &str,
    line: usize,
    backends: &HashMap<&str, &Proxy>,
    front_headers: &[(String, Option<String>)],
    cx: &mut Ctx<'_>,
) -> Option<Parts> {
    let Some(back) = backends.get(name).copied() else {
        cx.diags.error(line, format!("бэкенд \"{name}\" не найден"));
        return None;
    };
    if back.mode != Mode::Http {
        cx.diags.error(
            line,
            format!("бэкенд \"{name}\" в режиме tcp, фронтенд в режиме http: режимы не совпадают"),
        );
        return None;
    }
    if !std::ptr::eq(front, back)
        && back.kind == Kind::Listen
        && back.http_rules.iter().any(|r| r.frontend)
    {
        cx.diags.error(back.line, format!("listen \"{name}\" служит бэкендом другого фронтенда: его правила http не переносятся"));
        return None;
    }
    let enabled = enabled_servers(back);
    if enabled.is_empty() {
        cx.diags.error(
            back.line,
            format!("в бэкенде \"{name}\" нет включённых серверов"),
        );
        return None;
    }
    let backends_out = backend_list(&enabled, cx)?;
    let health = health_of(back, &enabled, false, cx)?;
    let timeouts = http_timeouts(front, back);
    if let Some((_, l)) = front.timeouts.get("client") {
        cx.diags.warn(
            *l,
            "timeout client не переносится в HTTP: у UniProxy нет таймаута неактивности клиента",
        );
    }
    if let Some((_, l)) = back.timeouts.get("server") {
        cx.diags.warn(
            *l,
            "timeout server переносится как полный таймаут запроса: приблизительно",
        );
    }
    if let Some((_, l)) = back.retries {
        cx.diags.warn(l, "retries для HTTP не переносится: повторы HTTP-запросов в UniProxy не настраиваются так же");
    }
    if let Some((_, l)) = front.maxconn {
        cx.diags.warn(
            l,
            "maxconn для HTTP-фронтенда не переносится: лимита соединений на HTTP-листенер нет",
        );
    }
    let balance = back
        .balance
        .as_ref()
        .map(|(b, _)| b.clone())
        .unwrap_or(Balance::RoundRobin);
    let headers = headers_from(front_headers, &backend_header_rules(back));
    let back_rules: Vec<&HttpRule> = back.http_rules.iter().filter(|r| !r.frontend).collect();
    header_order(&back_rules, cx);
    let req = verbatim_texts(&back_rules, &back.acls, false);
    let resp = verbatim_texts(&back_rules, &back.acls, true);
    Some(Parts {
        proxy: ProxyOut {
            balance,
            health,
            timeouts,
            backend_tls: backend_tls_of(&enabled, cx)?,
            ..ProxyOut::new(backends_out)
        },
        headers,
        req,
        resp,
    })
}

/// `verify`, `ca-file` and `sni` of the TLS servers: UniProxy has one setting per route.
fn backend_tls_of(
    servers: &[&Server],
    cx: &mut Ctx<'_>,
) -> Option<uniproxy_config::model::BackendTls> {
    let tls: Vec<&&Server> = servers
        .iter()
        .filter(|s| s.params.ssl == Some(true))
        .collect();
    let mut out = uniproxy_config::model::BackendTls::default();
    let Some(first) = tls.first() else {
        return Some(out);
    };
    for s in &tls[1..] {
        if s.params.verify != first.params.verify
            || s.params.ca_file != first.params.ca_file
            || s.params.sni != first.params.sni
        {
            cx.diags.error(
                s.line,
                "verify/ca-file/sni различаются у серверов бэкенда: UniProxy задаёт их на маршрут",
            );
            return None;
        }
    }
    // HAProxy's default is verify required only with ssl-server-verify required (the global
    // default), which is what we do too.
    out.verify = first.params.verify.unwrap_or(true);
    out.ca = first.params.ca_file.as_ref().map(std::path::PathBuf::from);
    out.sni = first.params.sni.clone();
    if !out.verify {
        cx.diags.warn(
            first.line,
            "verify none: сертификаты бэкендов не проверяются — только для тестовых стендов",
        );
        out.ca = None;
    }
    Some(out)
}

fn enabled_servers(back: &Proxy) -> Vec<&Server> {
    back.servers
        .iter()
        .filter(|s| s.params.disabled != Some(true))
        .collect()
}

fn backend_list(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<Vec<Backend>> {
    let mut out: Vec<Backend> = Vec::new();
    for s in servers {
        let addr = s.addr.clone()?;
        let weight = s.params.weight.unwrap_or(1);
        if !(1..=256).contains(&weight) {
            cx.diags.error(s.line, format!("weight сервера \"{}\" = {weight} вне диапазона 1..256: для выключенного сервера используйте disabled", s.name));
            return None;
        }
        if out.iter().any(|b| b.addr == addr) {
            cx.diags.error(s.line, format!("адрес сервера \"{}\" повторяет другой сервер бэкенда: UniProxy требует разные адреса", s.name));
            return None;
        }
        out.push(Backend {
            weight: weight as u16,
            backup: s.params.backup.unwrap_or(false),
            max_connections: s.params.maxconn,
            tls: s.params.ssl.unwrap_or(false),
            slowstart: s.params.slowstart.map(Duration::from_millis),
            ..Backend::new(addr)
        });
    }
    Some(out)
}

/// Проверки здоровья бэкенда. Все включённые серверы должны быть одинаковы.
fn health_of(
    back: &Proxy,
    servers: &[&Server],
    tcp: bool,
    cx: &mut Ctx<'_>,
) -> Option<HealthCheck> {
    if let (true, Some(Check::Http { line, .. })) = (tcp, &back.check) {
        cx.diags.error(
            *line,
            "option httpchk в TCP-бэкенде не переносится: в TCP нет HTTP-проверки",
        );
        return None;
    }
    let checked: Vec<bool> = servers
        .iter()
        .map(|s| s.params.check.unwrap_or(false))
        .collect();
    let defaults = if tcp { HealthCheck::tcp() } else { HealthCheck::default() };
    let path_default = defaults.path.clone();
    if checked.iter().all(|c| !c) {
        return Some(HealthCheck { enabled: false, ..defaults });
    }
    if let Some(i) = checked.iter().position(|c| !c) {
        cx.diags.error(
            servers[i].line,
            format!("check включён не у всех серверов бэкенда: проверки UniProxy общие для бэкенда (сервер \"{}\")", servers[i].name),
        );
        return None;
    }
    let inter = uniform(servers, |s| s.params.inter.unwrap_or(2_000), "inter", cx)?;
    let fall = uniform(servers, |s| s.params.fall.unwrap_or(3), "fall", cx)?;
    let rise = uniform(servers, |s| s.params.rise.unwrap_or(2), "rise", cx)?;

    let path = match &back.check {
        Some(Check::Http { method, uri, line }) => {
            match method.as_deref() {
                Some("GET") => {}
                Some(m) => cx.diags.warn(
                    *line,
                    format!("метод проверки {m} заменён на GET: UniProxy проверяет GET"),
                ),
                None => cx.diags.warn(
                    *line,
                    "option httpchk без метода: HAProxy использует OPTIONS, UniProxy проверяет GET",
                ),
            }
            if tcp {
                None
            } else {
                Some(uri.clone().unwrap_or_else(|| "/".to_string()))
            }
        }
        Some(Check::Tcp { line }) => {
            if !tcp {
                cx.diags.warn(
                    *line,
                    "TCP-проверка заменена HTTP GET /: UniProxy проверяет HTTP",
                );
            }
            path_default
        }
        None => {
            if !tcp {
                cx.diags.warn(servers[0].line, "check без option httpchk: HAProxy делает TCP-проверку, UniProxy делает HTTP GET /");
            }
            path_default
        }
    };
    let timeout = back
        .timeouts
        .get("check")
        .map(|(ms, _)| *ms)
        .unwrap_or(inter);
    Some(HealthCheck {
        enabled: true,
        path,
        every: Duration::from_millis(inter),
        timeout: Duration::from_millis(timeout),
        rise,
        fall,
        ..defaults
    })
}

fn uniform<T: PartialEq + Copy + std::fmt::Display>(
    servers: &[&Server],
    get: impl Fn(&Server) -> T,
    what: &str,
    cx: &mut Ctx<'_>,
) -> Option<T> {
    let first = get(servers[0]);
    for s in &servers[1..] {
        if get(s) != first {
            cx.diags.error(
                s.line,
                format!("{what} у серверов бэкенда разный: UniProxy берёт одно значение на бэкенд"),
            );
            return None;
        }
    }
    Some(first)
}

/// `timeout tarpit` of a proxy; HAProxy falls back to `timeout connect`.
fn tarpit_of(p: &Proxy) -> Duration {
    ["tarpit", "connect"]
        .iter()
        .find_map(|k| p.timeouts.get(*k))
        .map_or(Timeouts::DEFAULT_TARPIT, |(ms, _)| Duration::from_millis(*ms))
}

fn http_timeouts(front: &Proxy, back: &Proxy) -> Timeouts {
    let ms = |m: &Proxy, k: &str| m.timeouts.get(k).map(|(v, _)| Duration::from_millis(*v));
    let ka = ms(front, "http-keep-alive").or_else(|| ms(back, "http-keep-alive"));
    let connect = ms(back, "connect").unwrap_or(Duration::from_secs(5));
    Timeouts {
        connect,
        request: ms(back, "server").unwrap_or(Duration::from_secs(30)),
        idle: ka.unwrap_or(Duration::from_secs(60)),
        // HAProxy: timeout queue defaults to timeout connect.
        queue: ms(back, "queue").unwrap_or(connect),
        tarpit: tarpit_of(back),
    }
}

/// TCP-фронтенд: по одному listener-у на bind.
fn tcp_frontend(
    p: &Proxy,
    backends: &HashMap<&str, &Proxy>,
    lists: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Vec<TcpListener> {
    for r in p.http_rules.iter().filter(|r| !r.inherited) {
        cx.diags.error(
            r.line,
            "правила http-request и http-response в TCP-режиме не переносятся",
        );
    }
    if p.binds.is_empty() {
        cx.diags
            .warn(p.line, "TCP-фронтенд без bind: listener не создан");
        return Vec::new();
    }
    if let Some(b) = p.binds.iter().find(|b| b.ssl) {
        cx.diags.error(
            b.line,
            "ssl в TCP-режиме не поддерживается: TLS терминируется только для HTTP",
        );
        return Vec::new();
    }

    // tcp-request → `tcp.tcp_request`, ACL, которые на них ссылаются → `tcp.acls`. Проверка тем же
    // путём, что сервис: `TcpRules::compile`. Ошибки приходят строками `haproxy.cfg:N: ...`.
    let tcp_lines: Vec<RuleText> = p
        .tcp_rules
        .iter()
        .map(|r| rule_text(&r.text, r.line))
        .collect();
    let tcp_texts: Vec<&str> = tcp_lines.iter().map(|r| r.text.as_str()).collect();
    let tcp_acls = select_acls(&tcp_texts, &[&p.acls], cx);
    for a in &tcp_acls {
        check_auth(&a.body.text, a.body.line, lists, cx);
    }
    for r in &tcp_lines {
        check_auth(&r.text, r.line, lists, cx);
    }
    if let Err(msg) = TcpRules::compile(&tcp_acls, &tcp_lines, cx.base_dir.map(|d| d.to_path_buf()))
    {
        for m in msg.lines() {
            let (line, text) = locate(m);
            cx.diags.error(line, text);
        }
        return Vec::new();
    }

    let mut target: Option<(String, usize)> = None;
    for u in &p.uses {
        match u.cond {
            CondSrc::Always => {
                if target.is_none() {
                    target = Some((u.backend.clone(), u.line));
                } else {
                    cx.diags.warn(u.line, "правило use_backend не используется: раньше сработает другое правило");
                }
            }
            _ => cx.diags.error(u.line, "условная маршрутизация в TCP не переносится: в TCP-потоке нет признаков для выбора бэкенда"),
        }
    }
    if target.is_none() {
        target = default_target(p);
    }
    let Some((name, line)) = target else {
        cx.diags.error(p.line, "TCP-фронтенд без бэкенда");
        return Vec::new();
    };
    let Some(back) = backends.get(name.as_str()).copied() else {
        cx.diags.error(line, format!("бэкенд \"{name}\" не найден"));
        return Vec::new();
    };
    if back.mode != Mode::Tcp {
        cx.diags.error(
            line,
            format!("бэкенд \"{name}\" в режиме http, фронтенд в режиме tcp: режимы не совпадают"),
        );
        return Vec::new();
    }
    let enabled = enabled_servers(back);
    if enabled.is_empty() {
        cx.diags.error(
            back.line,
            format!("в бэкенде \"{name}\" нет включённых серверов"),
        );
        return Vec::new();
    }
    let Some(backends_out) = backend_list(&enabled, cx) else {
        return Vec::new();
    };
    let Some(health) = health_of(back, &enabled, true, cx) else {
        return Vec::new();
    };
    let Some(balance) = tcp_balance(back, cx) else {
        return Vec::new();
    };
    let Some(send_proxy) = send_proxy_of(&enabled, cx) else {
        return Vec::new();
    };
    let Some(timeouts) = tcp_timeouts(p, back, cx) else {
        return Vec::new();
    };
    let max_connections = match p.maxconn {
        None => 100_000,
        Some((n, _)) if (1..=10_000_000).contains(&n) => n as u32,
        Some((n, l)) => {
            cx.diags
                .error(l, format!("maxconn {n} вне диапазона 1..10000000"));
            return Vec::new();
        }
    };
    let retries = match back.retries {
        None => 3,
        Some((n, _)) if n <= 10 => n as u32,
        Some((n, l)) => {
            cx.diags
                .error(l, format!("retries {n} вне диапазона 0..10"));
            return Vec::new();
        }
    };

    let Some(tcp_tls) = backend_tls_of(&enabled, cx) else {
        return Vec::new();
    };
    p.binds
        .iter()
        .map(|b| TcpListener {
            listen: b.addr.clone(),
            backends: backends_out.clone(),
            balance: balance.clone(),
            health: health.clone(),
            timeouts: timeouts.clone(),
            backend_tls: tcp_tls.clone(),
            acls: Vec::new(),
            tcp_request: Vec::new(),
            accept_proxy: b.accept_proxy,
            send_proxy,
            max_connections,
            retries,
            listen_opts: Default::default(),
            server_keepalive: None,
            server_nolinger: false,
            source: None,
            server_tfo: false,
        })
        .collect::<Vec<TcpListener>>()
        .into_iter()
        .map(|mut l| {
            l.acls = tcp_acls.clone();
            l.tcp_request = tcp_lines.clone();
            l
        })
        .collect()
}

fn tcp_balance(back: &Proxy, cx: &mut Ctx<'_>) -> Option<Balance> {
    let Some((b, line)) = &back.balance else {
        return Some(Balance::RoundRobin);
    };
    match b {
        Balance::RoundRobin
        | Balance::LeastConn
        | Balance::Random
        | Balance::Source
        | Balance::First => Some(b.clone()),
        other => {
            let name = match other {
                Balance::Uri(_) => "uri".to_string(),
                Balance::Header(h) => format!("hdr({h})"),
                _ => "?".to_string(),
            };
            cx.diags.error(
                *line,
                format!("balance {name} в TCP не переносится: в TCP нет HTTP-признаков"),
            );
            None
        }
    }
}

fn send_proxy_of(servers: &[&Server], cx: &mut Ctx<'_>) -> Option<ProxyProtocol> {
    let first = servers[0].params.send_proxy;
    for s in &servers[1..] {
        if s.params.send_proxy != first {
            cx.diags.error(s.line, "send-proxy задан не у всех серверов бэкенда: UniProxy отправляет один вариант на listener");
            return None;
        }
    }
    Some(first.unwrap_or(ProxyProtocol::Off))
}

fn tcp_timeouts(p: &Proxy, back: &Proxy, cx: &mut Ctx<'_>) -> Option<TcpTimeouts> {
    let connect = back
        .timeouts
        .get("connect")
        .map(|(v, _)| Duration::from_millis(*v))
        .unwrap_or(Duration::from_secs(5));
    let client = p.timeouts.get("client");
    let server = back.timeouts.get("server");
    let idle = match (client, server) {
        (None, None) => Duration::from_secs(60),
        (Some((c, l)), None) => {
            cx.diags.warn(
                *l,
                "timeout client в TCP переносится как общий таймаут простоя: приблизительно",
            );
            Duration::from_millis(*c)
        }
        (None, Some((s, l))) => {
            cx.diags.warn(
                *l,
                "timeout server в TCP переносится как общий таймаут простоя: приблизительно",
            );
            Duration::from_millis(*s)
        }
        (Some((c, l)), Some((s, _))) => {
            cx.diags.warn(*l, "timeout client и server в TCP переносятся как один таймаут простоя (меньший): приблизительно");
            Duration::from_millis((*c).min(*s))
        }
    };
    let queue = back
        .timeouts
        .get("queue")
        .map(|(v, _)| Duration::from_millis(*v))
        .unwrap_or(connect);
    Some(TcpTimeouts {
        connect,
        idle,
        queue,
    })
}
