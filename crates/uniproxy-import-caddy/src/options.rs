//! The global options.

use crate::acme::{self, Acme};
use crate::dns;
use crate::duration::millis;
use crate::flow::Cx;
use crate::test::ranges;
use crate::tls;
use crate::tree::Stmt;
use crate::values::has_placeholder;

#[derive(Debug, Clone)]
pub struct Options {
    pub http_port: u16,
    pub https_port: u16,
    pub default_bind: Vec<String>,
    /// `auto_https`: certificates for names, and redirects to HTTPS.
    pub certs: bool,
    pub redirects: bool,
    pub local_certs: bool,
    /// What a site has that says nothing else.
    pub acme: Acme,
    /// `dns`: the provider for those that name none.
    pub dns: Option<Stmt>,
    pub dns_is_used: bool,
    /// A provider is not there because of an error: whoever needs it tells of nothing new.
    pub dns_is_wrong: bool,
    /// Who is asked about a name before it gets a certificate on demand.
    pub ask: Option<String>,
    pub trusted: Vec<String>,
    /// Some of them are trusted by a proxy of a site alone.
    pub trusted_by_some: bool,
    /// Fields besides `X-Forwarded-For` that say who the client is, the best first.
    pub ip_headers: Vec<String>,
    pub http2: bool,
    pub http3: bool,
    /// In milliseconds.
    pub read_header: Option<u64>,
    pub idle: Option<u64>,
    pub max_header: Option<u64>,
    /// `Some`: clients speak the PROXY protocol, those of these ranges (all, if there are none).
    pub proxy_protocol: Option<Vec<String>>,
    pub grace: Option<u64>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            http_port: 80,
            https_port: 443,
            default_bind: Vec::new(),
            certs: true,
            redirects: true,
            local_certs: false,
            acme: Acme::default(),
            dns: None,
            dns_is_used: false,
            dns_is_wrong: false,
            ask: None,
            trusted: Vec::new(),
            trusted_by_some: false,
            ip_headers: Vec::new(),
            http2: true,
            http3: true,
            read_header: None,
            idle: None,
            max_header: None,
            proxy_protocol: None,
            grace: None,
        }
    }
}

/// What has no counterpart, with what to do instead. None of it lets anybody in.
const NOT_THERE: [(&str, &str); 19] = [
    ("debug", "сообщения прокси одни и те же"),
    ("log", "журнал самого прокси идёт в stderr, а журнал доступа задают сайты"),
    ("storage", "сертификаты UniProxy хранит в tls.storage и по-своему: при первом запуске он выпустит их заново"),
    ("storage_clean_interval", "хранилище чистить не нужно"),
    ("storage_check", "права на хранилище проверяются при запуске"),
    ("renew_interval", "сертификаты продлеваются сами"),
    ("renewal_window_ratio", "сертификаты продлеваются сами"),
    ("preferred_chains", "берётся цепочка, которую даёт центр"),
    ("cert_lifetime", "срок сертификата выбирает центр"),
    ("pki", "свой центр сертификации UniProxy создаёт сам (tls: internal)"),
    ("metrics", "метрики — на listen.admin, /metrics"),
    ("events", "событий нет"),
    ("shutdown_delay", "остановка начинается сразу"),
    ("default_sni", "сертификат для клиента без SNI — tls.default_cert"),
    ("fallback_sni", "сертификат для незнакомого имени — tls.default_cert"),
    ("ech", "Encrypted ClientHello нет"),
    ("filesystem", "файлы отдаются только с диска"),
    ("frankenphp", "PHP — отдельный сервер FastCGI"),
    ("ocsp_interval", "обновление OCSP задаёт tls.ocsp"),
];

/// What UniProxy does or does not do without being told.
const SAME: [&str; 3] = ["skip_install_trust", "persist_config", "ocsp_stapling"];

pub fn read(cx: &mut Cx<'_>, all: &[Stmt]) {
    cx.options.dns = all.iter().find(|s| s.name() == "dns").cloned();
    let issuers: Vec<&Stmt> = all.iter().filter(|s| s.name() == "cert_issuer").collect();
    let issuer = tls::one_of(cx, &issuers);
    for stmt in all {
        let (name, args, spot) = (stmt.name(), stmt.args(), &stmt.spot);
        match (name, args.as_slice()) {
            ("admin", ["off"]) => {}
            ("admin", _) => spot.warn(cx.diags, "admin не переносится: API у UniProxy свой, он включается в listen.admin"),
            ("http_port", [port]) => match port.parse() {
                Ok(port) if port > 0 => cx.options.http_port = port,
                _ => spot.error(cx.diags, format!("http_port: порт \"{port}\"")),
            },
            ("https_port", [port]) => match port.parse() {
                Ok(port) if port > 0 => cx.options.https_port = port,
                _ => spot.error(cx.diags, format!("https_port: порт \"{port}\"")),
            },
            ("default_bind", addrs) => cx.options.default_bind = addrs.iter().map(|a| (*a).to_owned()).collect(),
            ("email", [email]) => cx.options.acme.email = Some((*email).to_owned()),
            ("acme_ca", [ca]) => cx.options.acme.ca = Some((*ca).to_owned()),
            // (It has told of its errors.)
            ("acme_dns", _) => cx.options.acme.dns = dns::provider(cx, stmt),
            ("acme_eab" | "eab", _) => cx.options.acme.eab = acme::common_eab(cx, stmt),
            ("acme_ca_root", _) => acme::own_root(cx, spot),
            ("dns", _) => {}
            ("on_demand_tls", _) => cx.options.ask = asked(cx, stmt),
            ("cert_issuer", _) if issuer.is_some_and(|i| std::ptr::eq(i, stmt)) => {
                if args.first() == Some(&"internal") {
                    cx.options.local_certs = true;
                } else {
                    let mut acme = cx.options.acme.clone();
                    tls::issuer_acme(cx, stmt, &mut acme);
                    cx.options.acme = acme;
                }
            }
            ("cert_issuer", _) => {}
            ("local_certs", []) => cx.options.local_certs = true,
            ("key_type", [kind]) => cx.options.acme.curve = curve(cx, kind, stmt),
            ("auto_https", modes) if !modes.is_empty() => {
                for mode in modes {
                    match *mode {
                        "off" => (cx.options.certs, cx.options.redirects) = (false, false),
                        "disable_redirects" => cx.options.redirects = false,
                        "disable_certs" => cx.options.certs = false,
                        "ignore_loaded_certs" | "prefer_wildcard" => spot.warn(cx.diags, format!("auto_https {mode} не переносится: сайт без своего сертификата берёт подходящий из tls.certs, а без него — из ACME")),
                        other => spot.error(cx.diags, format!("auto_https: нет вида \"{other}\"")),
                    }
                }
            }
            ("grace_period", [t]) => {
                cx.options.grace = millis(t).filter(|t| *t > 0);
                if cx.options.grace.is_none() {
                    spot.error(cx.diags, format!("grace_period: длительность \"{t}\""));
                }
            }
            ("order", _) => {
                let mut order = std::mem::take(&mut cx.order);
                order.change(stmt, cx.diags);
                cx.order = order;
            }
            ("servers", args) => servers(cx, stmt, args),
            (name, _) if SAME.contains(&name) => {}
            (name, _) => match NOT_THERE.iter().find(|(n, _)| *n == name) {
                Some((_, instead)) => spot.warn(cx.diags, format!("{name} не переносится: {instead}")),
                None => spot.error(cx.diags, format!("неизвестная глобальная настройка \"{name}\"")),
            },
        }
    }
}

/// `on_demand_tls`: the address that is asked about a name.
fn asked(cx: &mut Cx<'_>, stmt: &Stmt) -> Option<String> {
    let mut found = None;
    for sub in stmt.body() {
        let (args, spot) = (sub.args(), &sub.spot);
        let url = match (sub.name(), args.as_slice()) {
            ("ask", [url]) | ("permission", ["http", url]) => (*url).to_owned(),
            ("permission", ["http"]) => match sub.body() {
                [only] if only.name() == "endpoint" && only.words.len() == 2 => only.words[1].text.clone(),
                _ => {
                    spot.error(cx.diags, "permission http: нужен адрес");
                    return None;
                }
            },
            ("permission", _) => {
                spot.error(cx.diags, "permission: UniProxy спрашивает об имени только по HTTP (ask, permission http). Без этого сертификат получал бы любой");
                return None;
            }
            ("interval" | "burst", _) => {
                spot.warn(cx.diags, format!("on_demand_tls: {} не переносится: новых имён в час — не больше tls.on_demand.per_hour (90)", sub.name()));
                continue;
            }
            _ => {
                spot.error(cx.diags, "on_demand_tls: переносятся ask и permission http");
                return None;
            }
        };
        if has_placeholder(&url) {
            spot.error(cx.diags, "on_demand_tls: подстановки в адресе не переносятся, нужен сам адрес или {$ИМЯ}");
            return None;
        }
        spot.warn(cx.diags, "on_demand_tls: «да» для UniProxy — только ответ 200, а не любой 2xx, как в Caddy");
        found = Some(url);
    }
    found
}

/// The curve of the keys of certificates.
pub fn curve(cx: &mut Cx<'_>, kind: &str, stmt: &Stmt) -> Option<&'static str> {
    match kind {
        "p256" => Some("P-256"),
        "p384" => Some("P-384"),
        other => {
            stmt.spot.warn(cx.diags, format!("key_type {other}: ключи сертификатов UniProxy — P-256 или P-384, взят P-256"));
            None
        }
    }
}

fn servers(cx: &mut Cx<'_>, stmt: &Stmt, of: &[&str]) {
    for sub in stmt.body() {
        let (args, spot) = (sub.args(), &sub.spot);
        let texts = |args: &[&str]| args.iter().map(|a| (*a).to_owned()).collect::<Vec<String>>();
        // Trust that is for one address alone is not given to all of them.
        if !of.is_empty() {
            match sub.name() {
                "trusted_proxies" | "client_ip_headers" | "listener_wrappers" => {
                    spot.error(cx.diags, format!("servers {}: {} для одного адреса не переносится, в UniProxy это одно на все слушатели", of.join(" "), sub.name()));
                    continue;
                }
                _ => cx.once(spot, "servers с адресом: в UniProxy эти настройки одни на все слушатели"),
            }
        }
        match (sub.name(), args.as_slice()) {
            ("timeouts", []) => {
                for line in sub.body() {
                    let time = match line.args().first().map(|t| (*t, millis(t))) {
                        Some((_, Some(ms))) => Some(ms).filter(|ms| *ms > 0),
                        Some((t, None)) if t.starts_with('-') => None,
                        _ => {
                            line.spot.error(cx.diags, "timeouts: нужна длительность");
                            continue;
                        }
                    };
                    match line.name() {
                        "read_header" => cx.options.read_header = time,
                        "idle" => cx.options.idle = time,
                        "read_body" | "write" => line.spot.warn(cx.diags, format!("{} не переносится: предела на всё тело нет, есть предел молчания (timeouts.client маршрута) — 1 минута", line.name())),
                        "read_body_idle" | "write_idle" | "write_max_chunk" => line.spot.warn(cx.diags, format!("{} не переносится: предел молчания клиента — timeouts.client маршрута, перенесён как 1 минута", line.name())),
                        other => line.spot.error(cx.diags, format!("timeouts: нет предела \"{other}\"")),
                    }
                }
            }
            ("trusted_proxies", ["static", nets @ ..]) => match ranges(&texts(nets)) {
                Ok(nets) => cx.options.trusted.extend(nets),
                Err(word) => spot.error(cx.diags, format!("trusted_proxies: \"{word}\" — не адрес и не диапазон")),
            },
            ("trusted_proxies", _) => spot.error(cx.diags, "trusted_proxies: переносится только static со списком адресов"),
            ("trusted_proxies_strict" | "strict_sni_host" | "log_credentials" | "enable_full_duplex" | "metrics" | "name" | "0rtt" | "keepalive_interval" | "keepalive_idle" | "keepalive_count" | "observe_catchall_hosts", _) => {
                if matches!(sub.name(), "log_credentials" | "metrics") {
                    spot.warn(cx.diags, format!("{} не переносится", sub.name()));
                }
            }
            ("client_ip_headers", names) => cx.options.ip_headers = texts(names),
            ("max_header_size", [size]) => match crate::steps::bytes(size).filter(|n| *n >= 1024) {
                Some(n) => cx.options.max_header = Some(n),
                None => spot.error(cx.diags, format!("max_header_size: размер \"{size}\"")),
            },
            ("protocols", all) if !all.is_empty() => {
                cx.options.http2 = all.iter().any(|p| matches!(*p, "h2" | "h2c"));
                cx.options.http3 = all.contains(&"h3");
            }
            ("listener_wrappers", _) => {
                for wrapper in sub.body() {
                    match wrapper.name() {
                        "tls" => {}
                        "http_redirect" => wrapper.spot.warn(cx.diags, "http_redirect не переносится: открытый HTTP на порту HTTPS получает отказ"),
                        "proxy_protocol" => {
                            let mut from = Vec::new();
                            for line in wrapper.body() {
                                match line.name() {
                                    "allow" => match ranges(&texts(&line.args())) {
                                        Ok(nets) => from.extend(nets),
                                        Err(word) => line.spot.error(cx.diags, format!("allow: \"{word}\" — не адрес и не диапазон")),
                                    },
                                    "timeout" => {}
                                    other => line.spot.error(cx.diags, format!("proxy_protocol: \"{other}\" не переносится")),
                                }
                            }
                            wrapper.spot.warn(cx.diags, "proxy_protocol: здесь заголовок PROXY обязателен, соединение без него и с других адресов закрывается (Caddy принял бы такое как обычное)");
                            cx.options.proxy_protocol = Some(from);
                        }
                        other => wrapper.spot.error(cx.diags, format!("listener_wrappers: \"{other}\" не переносится")),
                    }
                }
            }
            (name, _) => spot.error(cx.diags, format!("servers: \"{name}\" не переносится")),
        }
    }
}

/// `trusted_proxies` of the proxies in the sites: UniProxy trusts for all of them, and what a request is like is
/// asked before its proxy is known.
pub fn trust_of_proxies(cx: &mut Cx<'_>, all: &[Stmt]) {
    for stmt in all {
        if stmt.name() == "trusted_proxies" {
            let texts: Vec<String> = stmt.args().iter().map(|a| (*a).to_owned()).collect();
            match ranges(&texts) {
                Ok(nets) => {
                    stmt.spot.warn(cx.diags, "trusted_proxies у reverse_proxy: в UniProxy список один на все сайты");
                    for net in nets {
                        if !cx.options.trusted.contains(&net) {
                            cx.options.trusted_by_some = true;
                            cx.options.trusted.push(net);
                        }
                    }
                }
                Err(word) => stmt.spot.error(cx.diags, format!("trusted_proxies: \"{word}\" — не адрес и не диапазон")),
            }
        }
        trust_of_proxies(cx, stmt.body());
    }
}
