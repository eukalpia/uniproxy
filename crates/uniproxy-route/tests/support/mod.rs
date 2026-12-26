//! Общие помощники для построения конфигов в тестах.
#![allow(dead_code)]

use uniproxy_config::model::{
    AccessLog, Action, Address, Backend, Config, GlobalTls, HeaderRules, HealthCheck, Limits, Listen,
    LogConfig, LogFormat, Matcher, PathMatch, Proxy, Redirect, Route, Site, TlsMode, ValueMatch,
};

pub fn config(sites: Vec<Site>) -> Config {
    Config {
        spoe: Vec::new(),
        http_errors: Vec::new(),
        fastcgi_apps: Vec::new(),
        resolvers: Vec::new(),
        log_profiles: Default::default(),
        loggers: Vec::new(),
        acme: Default::default(),
        listen: Listen {
            http: Some(Address::Any { port: 80 }),
            https: Some(Address::Any { port: 443 }),
            http3: None,
            admin: None,
            http_opts: Default::default(),
            https_opts: Default::default(),
            admin_opts: Default::default(),
            acls: Vec::new(),
            tcp_request: Vec::new(),
            quic_initial: Vec::new(),
            admin_tls: None,
            admin_names: Vec::new(),
            more: Vec::new(),
        },
        tls: GlobalTls::default(),
        log: LogConfig {
            access: AccessLog::Off,
            format: LogFormat::Default,
            tcp_format: LogFormat::Default,
            error_format: LogFormat::Default,
            separate_errors: false,
            tag: "uniproxy".into(),
            targets: Vec::new(),
            send_hostname: Default::default(),
            format_sd: None,
            to: Vec::new(),
        },
        limits: Limits::default(),
        sites,
        tcp: Vec::new(),
        userlists: Vec::new(),
        run: Default::default(),
        api: Default::default(),
        server_state: None,
        stats_file: None,
        stick_tables: Vec::new(),
        bandwidth: Vec::new(),
        trusted_proxies: Default::default(),
        dns: Default::default(),
        rings: Vec::new(),
        log_forwards: Vec::new(),
        mailers: Vec::new(),
        peers: Vec::new(),
        global_vars: Vec::new(),
        tracing: None,
        vrrp: Vec::new(),
        http_codes: Default::default(),
    }
}

pub fn site(host: &str, routes: Vec<Route>) -> Site {
    Site {
        spoe: Vec::new(),
        forward_auth: Default::default(),
        tracing: None,
        log: None,
        host: host.to_string(),
        listener: None,
        tls: TlsMode::Off,
        rate_limit: None,
        routes,
        http: uniproxy_config::model::HttpMode::Redirect,
        response_headers: HeaderRules::default(),
        acls: Vec::new(),
        http_request: Vec::new(),
        http_response: Vec::new(),
        http_after_response: Vec::new(),
        tarpit: std::time::Duration::from_secs(5),
        errorfiles: None,
        errors: Vec::new(),
        unique_id: None,
        captures: Default::default(),
        options: Default::default(),
        compress: None,
        decompress: None,
        cache: None,
        client_auth: None,
    }
}

/// Маршрут, который проксирует на бэкенд с именем `backend` (порт 80).
pub fn proxy_route(path: PathMatch, backend: &str) -> Route {
    route(path, Vec::new(), Vec::new(), Vec::new(), proxy_action(backend))
}

pub fn route(
    path: PathMatch,
    methods: Vec<String>,
    headers: Vec<(String, ValueMatch)>,
    query: Vec<(String, ValueMatch)>,
    action: Action,
) -> Route {
    Route {
        spoe: Vec::new(),
        forward_auth: Default::default(),
        tracing: None,
        name: None,
        by_name: Default::default(),
        matcher: Matcher {
            path,
            methods,
            headers,
            query,
            cond: None,
        },
        action,
        headers: HeaderRules::default(),
        response_headers: HeaderRules::default(),
        http_request: Vec::new(),
        http_response: Vec::new(),
        http_after_response: Vec::new(),
    }
}

pub fn proxy_action(backend: &str) -> Action {
    let addr = Address::Name { host: backend.to_string(), port: 80 };
    let health = HealthCheck { enabled: false, ..HealthCheck::tcp() };
    Action::Proxy(Proxy { health, ..Proxy::new(vec![Backend::new(addr)]) })
}

pub fn redirect_action(to: &str) -> Action {
    Action::Redirect(Redirect {
        to: to.to_string(),
        code: 302,
    })
}

/// Имя бэкенда, если действие — проксирование.
pub fn backend_name(action: &Action) -> &str {
    match action {
        Action::Proxy(p) => match &p.backends[0].addr {
            Address::Name { host, .. } => host,
            _ => panic!("ожидали имя бэкенда"),
        },
        Action::Redirect(_) | Action::Use(_) | Action::Stats(_) => panic!("ожидали проксирование"),
    }
}

/// Заголовки запроса для тестов. Имя сравнивается без учёта регистра (контракт роутера).
pub struct Hdrs<'a>(pub &'a [(&'a str, &'a str)]);

impl uniproxy_route::HeaderLookup for Hdrs<'_> {
    fn any(&self, name: &[u8], ok: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.0.iter().any(|(k, v)| k.as_bytes().eq_ignore_ascii_case(name) && ok(v.as_bytes()))
    }
}

pub fn headers<'a>(pairs: &'a [(&'a str, &'a str)]) -> Hdrs<'a> {
    Hdrs(pairs)
}
