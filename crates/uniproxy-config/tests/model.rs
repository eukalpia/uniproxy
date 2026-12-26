//! Нормализация: короткие формы раскрываются, значения по умолчанию видны в модели,
//! YAML 1.2 (yes/no/on/off остаются строками там, где ждут строку).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn name(host: &str, port: u16) -> Address {
    Address::Name {
        host: host.into(),
        port,
    }
}

fn default_health() -> HealthCheck {
    HealthCheck {
        port: None,
        addr: None,
        tls: None,
        send_proxy: None,
        path_fmt: None,
        body: None,
        vars: Vec::new(),
        send_state: false,
        h2: false,
        then: Vec::new(),
        comment: None,
        version: None, port_expr: None, alpn: None, send_comment: None, reuse: false,
        fcgi: None,
        enabled: true,
        path: Some("/".into()),
        every: Duration::from_secs(5),
        timeout: Duration::from_secs(2),
        rise: 2,
        fall: 3,
        fastinter: None,
        downinter: None,
        init_state: InitState::FullyUp,
        log_checks: false,
        kind: CheckKind::Http,
        expect: Vec::new(),
        disable_on_404: false,
        tcp_steps: Vec::new(),
        agent: None,
        method: "GET".into(),
        host: None,
        headers: Vec::new(),
        sni: None,
        observe: None,
        error_limit: 10,
        on_error: OnError::FailCheck,
        socks4: None,
    }
}

fn default_timeouts() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(5),
        request: Duration::from_secs(30),
        idle: Duration::from_secs(60),
        queue: Duration::from_secs(5),
        tarpit: Duration::from_secs(5),
        tunnel: None,
        client: None,
        client_fin: None,
        server_fin: None, client_independent: false, server_independent: false,
    }
}

fn proxy(route: &Route) -> &Proxy {
    match &route.action {
        Action::Proxy(p) => p,
        other => panic!("expected proxy, got {other:?}"),
    }
}

#[test]
fn shorthand_to_becomes_one_catch_all_route_with_defaults_filled() {
    let c = load("sites:\n  example.com:\n    to: [10.0.0.1:8080, db:8080]\n");
    assert_eq!(c.sites.len(), 1);
    let site = &c.sites[0];
    assert_eq!(site.host, "example.com");
    assert_eq!(site.tls, TlsMode::Auto { section: "default".into() });
    assert_eq!(site.rate_limit, None);
    assert_eq!(site.routes.len(), 1);
    let route = &site.routes[0];
    assert_eq!(route.matcher.path, PathMatch::Prefix(String::new()));
    assert!(route.matcher.methods.is_empty());
    assert!(route.matcher.headers.is_empty());
    assert!(route.matcher.query.is_empty());
    assert_eq!(route.headers, HeaderRules::default());
    let p = proxy(route);
    assert_eq!(p.balance, Balance::RoundRobin);
    assert_eq!(p.health, default_health());
    assert_eq!(p.timeouts, default_timeouts());
    assert_eq!(
        p.backends,
        vec![
            Backend { id: 1, ..Backend::new(Address::Ip("10.0.0.1:8080".parse::<SocketAddr>().unwrap())) },
            Backend { id: 2, ..Backend::new(name("db", 8080)) },
        ]
    );
    let b = &p.backends[0];
    assert_eq!((b.weight, b.backup, b.max_connections, b.tls), (1, false, None, false));
}

#[test]
fn minimal_config_has_visible_global_defaults() {
    let c = load("sites:\n  a.com:\n    to: a:1\n");
    assert_eq!(
        c.listen,
        Listen {
            http: Some(Address::Any { port: 80 }),
            https: Some(Address::Any { port: 443 }),
            http3: None,
            admin: None,
            http_opts: ListenOptions { names: ListenerNames { id: 1, ..Default::default() }, ..Default::default() },
            https_opts: ListenOptions { names: ListenerNames { id: 2, ..Default::default() }, ..Default::default() },
            admin_opts: Default::default(),
            acls: Vec::new(),
            tcp_request: Vec::new(),
            quic_initial: Vec::new(),
            admin_tls: None,
            admin_names: Vec::new(),
            command_sockets: Vec::new(),
            more: Vec::new(),
        }
    );
    assert_eq!(c.tls, GlobalTls::default());
    assert_eq!(
        c.log,
        LogConfig {
            fields: Vec::new(),
            access: AccessLog::Stdout,
            format: LogFormat::Default,
            tcp_format: LogFormat::Default,
            error_format: LogFormat::Default,
            separate_errors: false,
            tag: "uniproxy".into(),
            targets: Vec::new(),
            to: Vec::new(),
            send_hostname: SendHostname::Default,
            format_sd: None,
        }
    );
    assert_eq!(c.limits.max_header, ByteSize(16 * 1024));
    assert_eq!(c.limits.header_timeout, Duration::from_secs(10));
    assert_eq!(c.limits.max_body, None);
    assert!(c.tcp.is_empty());
}

#[test]
fn single_backend_scalar_and_object_forms() {
    let c = load("sites:\n  a.com:\n    to: a:1\n");
    assert_eq!(proxy(&c.sites[0].routes[0]).backends.len(), 1);

    let c = load("sites:\n  a.com:\n    to: {addr: a:1, weight: 4, backup: true}\n");
    assert_eq!(
        proxy(&c.sites[0].routes[0]).backends,
        vec![Backend {
            weight: 4,
            backup: true,
            id: 1,
            ..Backend::new(name("a", 1))
        }]
    );
}

#[test]
fn backend_object_form_with_defaults() {
    let c = load(
        "sites:\n  a.com:\n    to:\n      - addr: api2:8080\n        weight: 3\n      - addr: api3:8080\n        backup: true\n",
    );
    assert_eq!(
        proxy(&c.sites[0].routes[0]).backends,
        vec![
            Backend {
                weight: 3,
                id: 1,
                ..Backend::new(name("api2", 8080))
            },
            Backend {
                backup: true,
                id: 2,
                ..Backend::new(name("api3", 8080))
            },
        ]
    );
}

#[test]
fn host_names_are_lowercased_and_wildcards_kept() {
    let c = load("sites:\n  \"*.Example.COM\":\n    to: a:1\n");
    assert_eq!(c.sites[0].host, "*.example.com");
}

#[test]
fn sites_keep_declaration_order() {
    let c = load("sites:\n  b.com:\n    to: b:1\n  a.com:\n    to: a:1\n");
    let hosts: Vec<&str> = c.sites.iter().map(|s| s.host.as_str()).collect();
    assert_eq!(hosts, vec!["b.com", "a.com"]);
}

#[test]
fn path_matchers_exact_and_prefix() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /v1/*\n        to: a:1\n      - path: /old\n        to: a:1\n      - path: /*\n        to: a:1\n",
    );
    let routes = &c.sites[0].routes;
    assert_eq!(routes[0].matcher.path, PathMatch::Prefix("/v1".into()));
    assert_eq!(routes[1].matcher.path, PathMatch::Exact("/old".into()));
    assert_eq!(routes[2].matcher.path, PathMatch::Prefix(String::new()));
}

#[test]
fn route_without_path_matches_everything() {
    let c = load("sites:\n  a.com:\n    routes:\n      - to: a:1\n");
    assert_eq!(
        c.sites[0].routes[0].matcher.path,
        PathMatch::Prefix(String::new())
    );
}

#[test]
fn methods_headers_and_query_matchers() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        methods: [GET, POST]\n        header: {x-api-key: \"*\", X-Tenant: acme}\n        query: {v: \"2\", debug: \"*\"}\n        to: a:1\n",
    );
    let m = &c.sites[0].routes[0].matcher;
    assert_eq!(m.methods, vec!["GET".to_string(), "POST".to_string()]);
    assert_eq!(
        m.headers,
        vec![
            ("x-api-key".to_string(), ValueMatch::Present),
            ("x-tenant".to_string(), ValueMatch::Exact("acme".into())),
        ]
    );
    assert_eq!(
        m.query,
        vec![
            ("v".to_string(), ValueMatch::Exact("2".into())),
            ("debug".to_string(), ValueMatch::Present),
        ]
    );
}

#[test]
fn redirect_defaults_to_302_and_accepts_listed_codes() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /old/*\n        redirect: {to: \"https://example.com/new\"}\n      - path: /moved\n        redirect:\n          to: \"https://example.com/m\"\n          code: 301\n",
    );
    assert_eq!(
        c.sites[0].routes[0].action,
        Action::Redirect(Redirect {
            to: "https://example.com/new".into(),
            code: 302,
        })
    );
    assert_eq!(
        c.sites[0].routes[1].action,
        Action::Redirect(Redirect {
            to: "https://example.com/m".into(),
            code: 301,
        })
    );
}

#[test]
fn balance_variants_parse() {
    let cases = [
        ("round-robin", Balance::RoundRobin),
        ("least-conn", Balance::LeastConn),
        ("random", Balance::Random),
        ("source", Balance::Source),
        ("uri", Balance::Uri(UriOpts::default())),
        ("first", Balance::First),
        ("header:X-Id", Balance::Header("x-id".into())),
    ];
    for (text, expected) in cases {
        let src = format!(
            "sites:\n  a.com:\n    routes:\n      - path: /x\n        balance: {text}\n        to: a:1\n"
        );
        assert_eq!(
            proxy(&load(&src).sites[0].routes[0]).balance,
            expected,
            "{text}"
        );
    }
}

#[test]
fn health_off_keeps_other_fields_filled() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        health: off\n        to: a:1\n",
    );
    let h = &proxy(&c.sites[0].routes[0]).health;
    assert!(!h.enabled);
    assert_eq!(h.path, Some("/".to_string()));
    assert_eq!(h.every, Duration::from_secs(5));
    assert_eq!(h.rise, 2);
    assert_eq!(h.fall, 3);
}

#[test]
fn health_block_overrides_only_given_fields() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        health: {path: /healthz, every: 10s, rise: 1}\n        to: a:1\n",
    );
    assert_eq!(
        proxy(&c.sites[0].routes[0]).health,
        HealthCheck {
            port: None,
            addr: None,
            tls: None,
            send_proxy: None,
            path_fmt: None,
            body: None,
            vars: Vec::new(),
            send_state: false,
            h2: false,
            then: Vec::new(),
            comment: None,
            version: None, port_expr: None, alpn: None, send_comment: None, reuse: false,
            fcgi: None,
            enabled: true,
            path: Some("/healthz".into()),
            every: Duration::from_secs(10),
            timeout: Duration::from_secs(2),
            rise: 1,
            fall: 3,
            fastinter: None,
            downinter: None,
            init_state: InitState::FullyUp,
            log_checks: false,
            kind: CheckKind::Http,
            expect: Vec::new(),
            disable_on_404: false,
            tcp_steps: Vec::new(),
            agent: None,
            method: "GET".into(),
            host: None,
            headers: Vec::new(),
            sni: None,
            observe: None,
            error_limit: 10,
            on_error: OnError::FailCheck,
            socks4: None,
        }
    );
}

#[test]
fn timeouts_override_partially() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        timeouts: {connect: 1s}\n        to: a:1\n",
    );
    assert_eq!(
        proxy(&c.sites[0].routes[0]).timeouts,
        Timeouts {
            connect: Duration::from_secs(1),
            request: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            queue: Duration::from_secs(5),
            tarpit: Duration::from_secs(5),
            tunnel: None,
            client: None,
            client_fin: None,
            server_fin: None, client_independent: false, server_independent: false,
        }
    );
}

#[test]
fn rate_limit_is_parsed_on_site() {
    let c = load("sites:\n  a.com:\n    rate_limit: 1000/m per header:x-api-key\n    to: a:1\n");
    assert_eq!(
        c.sites[0].rate_limit,
        Some(RateLimit {
            count: 1000,
            period: Period::Minute,
            key: RateKey::Header("x-api-key".into()),
        })
    );
}

#[test]
fn tls_modes() {
    let c = load(
        "sites:\n  a.com:\n    tls: off\n    to: a:1\n  b.com:\n    tls:\n      cert: /etc/ssl/b.pem\n      key: /etc/ssl/b.key\n    to: a:1\n",
    );
    assert_eq!(c.sites[0].tls, TlsMode::Off);
    assert_eq!(
        c.sites[1].tls,
        TlsMode::Manual {
            cert: PathBuf::from("/etc/ssl/b.pem"),
            key: PathBuf::from("/etc/ssl/b.key"),
        }
    );
}

#[test]
fn norway_problem_yes_no_on_off_stay_strings_where_strings_are_expected() {
    // `no` как имя хоста, `no`, `on`, `yes`, `off` как значения заголовков — строки.
    let c = load(
        "sites:\n  no:\n    routes:\n      - path: /x\n        headers:\n          set: {x-flag: no, x-on: on, x-yes: yes, x-off: off}\n        to: a:1\n",
    );
    assert_eq!(c.sites[0].host, "no");
    assert_eq!(
        c.sites[0].routes[0].headers.set,
        vec![
            ("x-flag".to_string(), "no".to_string()),
            ("x-on".to_string(), "on".to_string()),
            ("x-yes".to_string(), "yes".to_string()),
            ("x-off".to_string(), "off".to_string()),
        ]
    );
}

#[test]
fn header_rules_are_parsed_and_names_lowercased() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        headers:\n          set: {X-A: b}\n          remove: [Server, X-Debug]\n        to: a:1\n",
    );
    assert_eq!(
        c.sites[0].routes[0].headers,
        HeaderRules {
            set: vec![("x-a".into(), "b".into())],
            remove: vec!["server".into(), "x-debug".into()],
        }
    );
}

#[test]
fn tcp_listener_defaults() {
    let c = load("tcp:\n  - listen: \":5432\"\n    to: [db1:5432, db2:5432]\n");
    assert_eq!(c.tcp.len(), 1);
    let t = &c.tcp[0];
    assert_eq!(t.listen, Address::Any { port: 5432 });
    assert_eq!(t.pool.balance, Balance::RoundRobin);
    assert_eq!(
        t.pool.health,
        HealthCheck {
            port: None,
            addr: None,
            tls: None,
            send_proxy: None,
            path_fmt: None,
            body: None,
            vars: Vec::new(),
            send_state: false,
            h2: false,
            then: Vec::new(),
            comment: None,
            version: None, port_expr: None, alpn: None, send_comment: None, reuse: false,
            fcgi: None,
            enabled: true,
            path: None,
            every: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            rise: 2,
            fall: 3,
            fastinter: None,
            downinter: None,
            init_state: InitState::FullyUp,
            log_checks: false,
            kind: CheckKind::Tcp,
            expect: Vec::new(),
            disable_on_404: false,
            tcp_steps: Vec::new(),
            agent: None,
            method: "GET".into(),
            host: None,
            headers: Vec::new(),
            sni: None,
            observe: None,
            error_limit: 10,
            on_error: OnError::FailCheck,
            socks4: None,
        }
    );
    assert_eq!(
        t.pool.timeouts,
        TcpTimeouts {
            connect: Duration::from_secs(5),
            idle: Duration::from_secs(60),
            server_fin: None, server_independent: false,
            queue: Duration::from_secs(5),
        }
    );
    assert_eq!(t.pool.backends.len(), 2);
}

#[test]
fn global_sections_are_parsed() {
    let c = load(
        "listen: { http: \":8080\", https: \"127.0.0.1:8443\" }\ntls: { acme_email: ops@example.com }\nlog: { access: /var/log/uniproxy.log, format: json }\nlimits: { max_header: 32k, max_body: 10m, header_timeout: 3s }\nsites:\n  a.com:\n    to: a:1\n",
    );
    assert_eq!(c.listen.http, Some(Address::Any { port: 8080 }));
    assert_eq!(
        c.listen.https,
        Some(Address::Ip("127.0.0.1:8443".parse().unwrap()))
    );
    assert_eq!(c.tls.acme_email.as_deref(), Some("ops@example.com"));
    assert_eq!(
        c.log.access,
        AccessLog::File(PathBuf::from("/var/log/uniproxy.log"))
    );
    assert_eq!(c.log.format, LogFormat::Json);
    assert_eq!(c.limits.max_header, ByteSize(32 * 1024));
    assert_eq!(c.limits.header_timeout, Duration::from_secs(3));
    assert_eq!(c.limits.max_body, Some(ByteSize(10 * 1024 * 1024)));
}

#[test]
fn access_log_off_and_stderr() {
    let c = load("log: { access: off }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.log.access, AccessLog::Off);
    let c = load("log: { access: stderr }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.log.access, AccessLog::Stderr);
}

#[test]
fn quoted_strings_keep_their_text() {
    let c = load(
        "sites:\n  a.com:\n    routes:\n      - path: /x\n        headers:\n          set: {x-q: \"12\"}\n        to: a:1\n",
    );
    assert_eq!(
        c.sites[0].routes[0].headers.set,
        vec![("x-q".to_string(), "12".to_string())]
    );
}

#[test]
fn site_shorthand_takes_balance_health_timeouts_and_backend_limits() {
    let c = uniproxy_config::from_yaml(
        "sites:\n  a.test:\n    to: [{ addr: \"10.0.0.1:80\", max_connections: 50 }, \"10.0.0.2:80\"]\n    balance: least-conn\n    health: off\n    timeouts: { queue: 2s }\n",
        "t.yaml",
    )
    .unwrap();
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!() };
    assert_eq!(p.balance, Balance::LeastConn);
    assert!(!p.health.enabled);
    assert_eq!(p.timeouts.queue, Duration::from_secs(2));
    assert_eq!(p.timeouts.connect, Duration::from_secs(5));
    assert_eq!(p.backends[0].max_connections, Some(50));
    assert_eq!(p.backends[1].max_connections, None);

    let e = uniproxy_config::from_yaml(
        "sites:\n  a.test:\n    balance: random\n    routes:\n      - to: \"10.0.0.1:80\"\n",
        "t.yaml",
    )
    .unwrap_err();
    assert!(e.iter().any(|e| e.message.contains("balance")), "{e:?}");
    let e = uniproxy_config::from_yaml("sites:\n  a.test:\n    to: { addr: \"10.0.0.1:80\", max_connections: 0 }\n", "t.yaml").unwrap_err();
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn run_options_and_tls_min_version_are_decoded() {
    let src = "run: { pidfile: /run/uniproxy.pid, hard_stop_after: 5s, cpu_map: auto }\ntls: { min_version: \"1.3\" }\nsites:\n  a.com:\n    to: a:1\n";
    let c = from_yaml(src, "t.yaml").unwrap();
    assert_eq!(c.run.pidfile.as_deref(), Some(std::path::Path::new("/run/uniproxy.pid")));
    assert_eq!(c.run.hard_stop_after, Duration::from_secs(5));
    assert_eq!(c.run.cpu_map, CpuMap::Auto);
    assert_eq!(c.tls.policy.min_version, TlsVersion::Tls13);
}

#[test]
fn run_defaults_are_off_30s_and_tls_1_2() {
    let c = from_yaml("sites:\n  a.com:\n    to: a:1\n", "t.yaml").unwrap();
    assert_eq!(c.run.pidfile, None);
    assert_eq!(c.run.hard_stop_after, Duration::from_secs(30));
    assert_eq!(c.run.cpu_map, CpuMap::Off);
    assert_eq!(c.tls.policy.min_version, TlsVersion::Tls12);
}

#[test]
fn run_options_and_tls_min_version_are_checked() {
    let site = "sites:\n  a.com:\n    to: a:1\n";
    for (yaml, needle) in [
        ("run: { pidfile: relative.pid }\n", "pidfile"),
        ("run: { hard_stop_after: 0s }\n", "длительность"),
        ("run: { cpu_map: sometimes }\n", "auto"),
        ("tls: { min_version: \"1.1\" }\n", "1.1"),
    ] {
        let errs = from_yaml(&format!("{yaml}{site}"), "t.yaml").unwrap_err();
        let text: String = errs.iter().map(|e| e.to_string()).collect();
        assert!(text.contains(needle), "{yaml}: {text}");
    }
}

#[test]
fn closing_is_spread_over_less_time_than_the_process_waits() {
    let run = |keys: &str| from_yaml(&format!("run: {{ {keys} }}\nsites:\n  a.com:\n    to: a:1\n"), "t.yaml");
    let spread = |keys: &str| run(keys).unwrap().run.close_spread;
    assert_eq!(spread("pidfile: /a"), CloseSpread::AtOnce);
    assert_eq!(spread("close_spread: 10s"), CloseSpread::Over(Duration::from_secs(10)));
    assert_eq!(spread("close_spread: 10m, hard_stop_after: 11m"), CloseSpread::Over(Duration::from_secs(600)));
    assert_eq!(spread("close_spread: never"), CloseSpread::Never);
    for (keys, needle) in [("close_spread: 30s", "hard_stop_after"), ("close_spread: 5s, hard_stop_after: 5s", "hard_stop_after"), ("close_spread: often", "длительность")] {
        let errors: String = run(keys).unwrap_err().iter().map(|e| e.to_string()).collect();
        assert!(errors.contains(needle), "{keys}: {errors}");
    }
}

#[test]
fn a_listener_can_be_off() {
    // Without HTTPS a site needs no `tls: off` of its own.
    let c = load("listen: { https: off }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!((c.listen.http, c.listen.https), (Some(Address::Any { port: 80 }), None));
    assert_eq!(c.sites[0].tls, TlsMode::Off);
    let c = load("listen: { http: off, admin: off }\nsites:\n  a.com:\n    tls: { cert: c.pem, key: k.pem }\n    to: a:1\n");
    assert_eq!((c.listen.http, c.listen.https, c.listen.admin), (None, Some(Address::Any { port: 443 }), None));
}

#[test]
fn the_default_ports_are_free_when_no_site_uses_them() {
    // Only TCP; and sites that all say `tls: off`.
    load("tcp:\n  - listen: \":80\"\n    to: a:1\n  - listen: \":443\"\n    to: a:1\n");
    load("sites:\n  a.com:\n    tls: off\n    to: a:1\ntcp:\n  - listen: \":443\"\n    to: a:1\n");
}
