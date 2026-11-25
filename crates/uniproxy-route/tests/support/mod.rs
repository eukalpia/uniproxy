//! Общие помощники для построения конфигов в тестах.
#![allow(dead_code)]

use std::time::Duration;

use uniproxy_config::model::{
    AccessLog, Action, Address, Backend, ByteSize, Config, GlobalTls, HeaderRules, HealthCheck,
    Limits, Listen, LogConfig, LogFormat, Matcher, PathMatch, Proxy, Redirect, Route, Site,
    TlsMode, Timeouts, ValueMatch,
};

pub fn config(sites: Vec<Site>) -> Config {
    Config {
        listen: Listen {
            http: Address::Any { port: 80 },
            https: Address::Any { port: 443 },
            admin: None,
        },
        tls: GlobalTls::default(),
        log: LogConfig {
            access: AccessLog::Off,
            format: LogFormat::Default,
            tag: "uniproxy".into(),
            targets: Vec::new(),
        },
        limits: Limits {
            max_header: ByteSize(16 * 1024),
            max_body: None,
            max_connections: 100_000,
            max_compressions: 256,
        },
        sites,
        tcp: Vec::new(),
        userlists: Vec::new(),
        run: Default::default(),
        api: Default::default(),
        stick_tables: Vec::new(),
    }
}

pub fn site(host: &str, routes: Vec<Route>) -> Site {
    Site {
        host: host.to_string(),
        tls: TlsMode::Off,
        rate_limit: None,
        routes,
        http: uniproxy_config::model::HttpMode::Redirect,
        response_headers: HeaderRules::default(),
        acls: Vec::new(),
        http_request: Vec::new(),
        http_response: Vec::new(),
        compress: None,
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
        matcher: Matcher {
            path,
            methods,
            headers,
            query,
        },
        action,
        headers: HeaderRules::default(),
        response_headers: HeaderRules::default(),
        http_request: Vec::new(),
        http_response: Vec::new(),
    }
}

pub fn proxy_action(backend: &str) -> Action {
    Action::Proxy(Proxy {
        backends: vec![Backend {
            addr: Address::Name {
                host: backend.to_string(),
                port: 80,
            },
            weight: 1,
            backup: false,
            max_connections: None,
            tls: false,
            slowstart: None,
        }],
        balance: uniproxy_config::model::Balance::RoundRobin,
        health: HealthCheck {
            enabled: false,
            path: None,
            every: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            rise: 2,
            fall: 3,
        },
        timeouts: Timeouts {
            connect: Duration::from_secs(5),
            request: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            queue: Duration::from_secs(5),
        },
        backend_tls: Default::default(),
    })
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
        Action::Redirect(_) => panic!("ожидали проксирование"),
    }
}

/// Заголовки запроса для тестов. Имя сравнивается без учёта регистра (контракт роутера).
pub struct Hdrs<'a>(pub &'a [(&'a str, &'a str)]);

impl uniproxy_route::HeaderLookup for Hdrs<'_> {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(k, _)| k.as_bytes().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_bytes())
    }
}

pub fn headers<'a>(pairs: &'a [(&'a str, &'a str)]) -> Hdrs<'a> {
    Hdrs(pairs)
}
