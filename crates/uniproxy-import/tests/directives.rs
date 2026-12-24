//! Таблично-подобные тесты: каждая поддерживаемая директива переходит в ожидаемое поле модели.

use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

/// Минимальная HTTP-обвязка: фронтенд с одним хостом и бэкенд с заданными строками.
fn http_site(frontend_extra: &str, backend_extra: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         {frontend_extra}\
         backend app\n\
         \x20   mode http\n\
         {backend_extra}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn bind_port_only_sets_http_listener() {
    let (cfg, _) = ok(&http_site("", ""));
    assert_eq!(cfg.listen.http, Some(Address::Any { port: 8080 }));
    assert_eq!(hosts(&cfg), ["a.example.com"]);
}

#[test]
fn bind_ip_and_port_sets_listener_address() {
    let src = http_site("", "").replace("bind :8080", "bind 10.0.0.5:80");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.listen.http, Some(Address::Ip("10.0.0.5:80".parse().unwrap())));
}

#[test]
fn bind_star_is_any_address() {
    let src = http_site("", "").replace("bind :8080", "bind *:8080");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.listen.http, Some(Address::Any { port: 8080 }));
}

#[test]
fn ssl_crt_sets_manual_tls_on_sites_and_warns_about_combined_pem() {
    let src = "frontend tls\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, diags) = ok(src);
    assert_eq!(cfg.listen.https, Some(Address::Any { port: 443 }));
    assert_eq!(
        site(&cfg, "a.example.com").tls,
        TlsMode::Manual {
            cert: "/etc/ssl/a.pem".into(),
            key: "/etc/ssl/a.pem".into()
        }
    );
    assert!(has_warning(&diags, 2, "PEM"), "{diags:#?}");
}

#[test]
fn plain_frontend_sites_have_tls_off() {
    let (cfg, _) = ok(&http_site("", ""));
    assert_eq!(site(&cfg, "a.example.com").tls, TlsMode::Off);
}

#[test]
fn ssl_bind_without_crt_is_error() {
    let src = http_site("", "").replace("bind :8080", "bind :443 ssl");
    let d = fail(&src);
    assert!(has_error(&d, 2, "crt"), "{d:#?}");
}

#[test]
fn balance_algorithms_map_to_model() {
    let cases = [
        ("roundrobin", Balance::RoundRobin),
        ("leastconn", Balance::LeastConn),
        ("source", Balance::Source),
        ("first", Balance::First),
        ("random", Balance::Random),
        ("uri", Balance::Uri(UriOpts::default())),
        ("hdr(X-Tenant)", Balance::Header("x-tenant".into())),
    ];
    for (algo, want) in cases {
        let src = http_site("", &format!("    balance {algo}\n"));
        let (cfg, _) = ok(&src);
        assert_eq!(
            only_proxy(&cfg, "a.example.com").balance,
            want,
            "balance {algo}"
        );
    }
}

#[test]
fn unsupported_balance_argument_is_error() {
    let src = http_site("", "    balance url_param user\n");
    let d = fail(&src);
    assert!(has_error(&d, 8, "balance"), "{d:#?}");
}

#[test]
fn server_weight_and_backup_map_to_backends() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080 weight 3\n\
               \x20   server s2 10.0.0.2:8080 backup\n";
    let (cfg, _) = ok(src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.backends.len(), 2);
    assert_eq!(p.backends[0].weight, 3);
    assert!(!p.backends[0].backup);
    assert!(p.backends[1].backup);
    assert_eq!(p.backends[1].weight, 1);
}

#[test]
fn server_without_port_is_error() {
    let src = http_site("", "").replace("10.0.0.1:8080", "10.0.0.1");
    let d = fail(&src);
    assert!(has_error(&d, 8, "порта"), "{d:#?}");
}

#[test]
fn server_weights_from_0_to_256_are_taken() {
    let with = |weight: u32| http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 weight {weight}"));
    for weight in [0, 256] {
        let (cfg, _) = ok(&with(weight));
        assert_eq!(u32::from(only_proxy(&cfg, "a.example.com").backends[0].weight), weight);
    }
    let d = fail(&with(257));
    assert!(has_error(&d, 8, "weight"), "{d:#?}");
}

#[test]
fn server_check_sets_health_with_inter_fall_rise_and_httpchk_uri() {
    let src = http_site("", "    option httpchk GET /healthz\n").replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8080 check inter 3s fall 4 rise 1",
    );
    let (cfg, _) = ok(&src);
    let h = only_proxy(&cfg, "a.example.com").health;
    assert!(h.enabled);
    assert_eq!(h.path.as_deref(), Some("/healthz"));
    assert_eq!(h.every, Duration::from_secs(3));
    assert_eq!(h.timeout, Duration::from_secs(3));
    assert_eq!((h.rise, h.fall), (1, 4));
}

/// `check` alone is a connection, and `option httpchk` alone asks with OPTIONS, as in HAProxy.
#[test]
fn a_check_is_the_check_haproxy_makes() {
    let of = |option: &str| {
        let src = http_site("", option).replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 check");
        only_proxy(&ok(&src).0, "a.example.com").health.clone()
    };
    assert_eq!(of("").kind, CheckKind::Tcp);
    assert_eq!(of("    option tcp-check\n").kind, CheckKind::Tcp);
    let h = of("    option httpchk\n");
    assert_eq!((h.kind, h.method.as_str(), h.path.as_deref()), (CheckKind::Http, "OPTIONS", Some("/")));
    let h = of("    option httpchk HEAD /up\n");
    assert_eq!((h.kind, h.method.as_str(), h.path.as_deref()), (CheckKind::Http, "HEAD", Some("/up")));
    let h = of("    option httpchk OPTIONS * HTTP/1.1 www.example.com\n");
    assert_eq!((h.method.as_str(), h.path.as_deref(), h.host.as_deref()), ("OPTIONS", Some("*"), Some("www.example.com")));
}

#[test]
fn httpchk_refuses_what_haproxy_refuses() {
    for (args, why) in [
        ("GET /up HTTP/1.1\\r\\nHost:\\ www", "http-check send"),
        ("up", "URI"),
        ("GET /up HTTP/1.1 www more", "лишнее слово"),
    ] {
        let src = http_site("", &format!("    option httpchk {args}\n")).replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 check");
        let d = fail(&src);
        assert!(d.iter().any(|x| x.message.contains(why)), "{args}: {d:#?}");
    }
}

#[test]
fn proto_and_alpn_of_a_server_say_http2() {
    let of = |params: &str| {
        let src = http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}"));
        let p = only_proxy(&ok(&src).0, "a.example.com").clone();
        (p.backends[0].tls, p.backends[0].http2)
    };
    assert_eq!(of("proto h2"), (false, true));
    assert_eq!(of("ssl alpn h2,http/1.1"), (true, true));
    assert_eq!(of("ssl alpn http/1.1"), (true, false));
    assert_eq!(of("proto h1"), (false, false));
    let d = fail(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 proto fcgi"));
    assert!(has_error(&d, 8, "fcgi"), "{d:#?}");
}

#[test]
fn servers_without_check_disable_health() {
    let (cfg, _) = ok(&http_site("", ""));
    assert!(!only_proxy(&cfg, "a.example.com").health.enabled);
}

#[test]
fn http_check_send_sets_uri_for_health_path() {
    let src = http_site(
        "",
        "    option httpchk\n    http-check send meth GET uri /ping\n",
    )
    .replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 check");
    let (cfg, _) = ok(&src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").health.path.as_deref(),
        Some("/ping")
    );
}

#[test]
fn timeouts_map_to_route_timeouts() {
    let src = "defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   timeout http-keep-alive 45s\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   timeout connect 3s\n\
               \x20   timeout server 20s\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let t = only_proxy(&cfg, "a.example.com").timeouts;
    assert_eq!(t.connect, Duration::from_secs(3));
    assert_eq!((t.request, t.idle), (Duration::from_secs(20), Duration::from_secs(20)));
    assert_eq!((t.client, t.client_fin, t.server_fin), (None, None, None));
    assert_eq!(cfg.limits.keepalive_timeout, Duration::from_secs(45));
}

#[test]
fn both_ends_have_timeouts_of_their_own() {
    let front = "    timeout client 30s\n    timeout client-fin 2s\n    timeout client-hs 4s\n";
    let (cfg, d) = ok(&http_site(front, "    timeout server-fin 3s\n    timeout tunnel 1h\n"));
    let secs = |n| Some(Duration::from_secs(n));
    let t = only_proxy(&cfg, "a.example.com").timeouts;
    assert_eq!((t.client, t.client_fin, t.server_fin, t.tunnel), (secs(30), secs(2), secs(3), secs(3600)));
    // Without timeouts of its own, the wait for the next request has that of the client.
    let l = &cfg.limits;
    assert_eq!((l.keepalive_timeout, l.handshake_timeout), (Duration::from_secs(30), secs(4)));
    assert_eq!(l.header_timeout, Duration::from_secs(10));
    assert!(!d.iter().any(|d| d.message.contains("timeout")), "{d:#?}");
}

#[test]
fn timeout_http_request_is_the_header_timeout() {
    let (cfg, _) = ok(&http_site("    timeout http-request 5s\n", ""));
    assert_eq!(cfg.limits.header_timeout, Duration::from_secs(5));
}

#[test]
fn redirect_location_with_code_and_condition() {
    let src = "frontend plain\n\
               \x20   bind :80\n\
               \x20   mode http\n\
               \x20   http-request redirect location https://www.example.com/ code 301 if { hdr(host) -i example.com }\n\
               \x20   acl www hdr(host) -i www.example.com\n\
               \x20   use_backend app if www\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "example.com");
    assert_eq!(s.routes.len(), 1);
    assert_eq!(
        s.routes[0].action,
        Action::Redirect(Redirect {
            to: "https://www.example.com/".into(),
            code: 301
        })
    );
    assert_eq!(s.tls, TlsMode::Off);
}

#[test]
fn redirect_default_code_is_302() {
    let src = "frontend plain\n\
               \x20   bind :80\n\
               \x20   mode http\n\
               \x20   http-request redirect location https://new.example.com/ if { hdr(host) -i old.example.com }\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        site(&cfg, "old.example.com").routes[0].action,
        Action::Redirect(Redirect {
            to: "https://new.example.com/".into(),
            code: 302
        })
    );
}

#[test]
fn redirect_with_relative_location_is_verbatim_rule() {
    let src = http_site(
        "    http-request redirect location /new if { hdr(host) -i old.example.com }\n",
        "",
    );
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_request
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(
        r,
        ["redirect location /new if { hdr(host) -i old.example.com }"]
    );
}

#[test]
fn redirect_scheme_is_verbatim_rule() {
    let src = http_site(
        "    http-request redirect scheme https if { hdr(host) -i old.example.com }\n",
        "",
    );
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_request
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(
        r,
        ["redirect scheme https if { hdr(host) -i old.example.com }"]
    );
}

#[test]
fn set_and_del_header_apply_to_backend_routes() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   http-request set-header X-Env prod\n\
               \x20   http-request del-header Server\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   http-request set-header X-Backend app1\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let h = site(&cfg, "a.example.com").routes[0].headers.clone();
    assert!(h.set.contains(&("x-env".into(), "prod".into())), "{h:?}");
    assert!(
        h.set.contains(&("x-backend".into(), "app1".into())),
        "{h:?}"
    );
    assert_eq!(h.remove, ["server"]);
}

#[test]
fn conditional_set_header_is_verbatim_rule() {
    let src = http_site("    http-request set-header X-Tls 1 if { ssl_fc }\n", "");
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_request
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(r, ["set-header X-Tls 1 if { ssl_fc }"]);
}

#[test]
fn http_request_auth_is_verbatim_rule() {
    let src = http_site(
        "    http-request auth realm admin if { path_beg /admin }\n",
        "",
    );
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_request
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(r, ["auth realm admin if { path_beg /admin }"]);
}

#[test]
fn http_response_rules_are_verbatim_site_rules() {
    let src = http_site(
        "    http-response set-header Strict-Transport-Security max-age=1\n",
        "",
    );
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_response
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(r, ["set-header Strict-Transport-Security max-age=1"]);
}

#[test]
fn acl_criteria_map_to_matchers() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   acl api path_beg /api/\n\
               \x20   acl health path /health\n\
               \x20   acl m method GET POST\n\
               \x20   acl key hdr(x-api-key) -m found\n\
               \x20   acl tenant hdr(x-tenant) acme\n\
               \x20   use_backend app if h api m key tenant\n\
               \x20   use_backend app if h health\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert_eq!(s.routes.len(), 2);
    let m = &s.routes[0].matcher;
    assert_eq!(m.path, PathMatch::Prefix("/api".into()));
    assert_eq!(m.methods, ["GET", "POST"]);
    assert!(
        m.headers
            .contains(&("x-api-key".into(), ValueMatch::Present))
    );
    assert!(
        m.headers
            .contains(&("x-tenant".into(), ValueMatch::Exact("acme".into())))
    );
    assert_eq!(s.routes[1].matcher.path, PathMatch::Exact("/health".into()));
}

#[test]
fn path_beg_without_trailing_slash_is_approximated_with_warning() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   acl api path_beg /api\n\
               \x20   use_backend app if h api\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, diags) = ok(src);
    assert_eq!(
        site(&cfg, "a.example.com").routes[0].matcher.path,
        PathMatch::Prefix("/api".into())
    );
    assert!(has_warning(&diags, 5, "/apix"), "{diags:#?}");
}

#[test]
fn hdr_dom_expands_to_exact_and_one_label_wildcard_with_warning() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl d hdr_dom(host) -i example.com\n\
               \x20   use_backend app if d\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, diags) = ok(src);
    assert_eq!(hosts(&cfg), ["example.com", "*.example.com"]);
    assert!(has_warning(&diags, 4, "hdr_dom"), "{diags:#?}");
}

#[test]
fn hdr_end_with_leading_dot_becomes_wildcard_site() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl d hdr_end(host) -i .example.com\n\
               \x20   use_backend app if d\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["*.example.com"]);
}

#[test]
fn or_condition_expands_to_one_route_per_alternative() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h1 hdr(host) -i a.example.com\n\
               \x20   acl h2 hdr(host) -i b.example.com\n\
               \x20   use_backend app if h1 || h2\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["a.example.com", "b.example.com"]);
    assert_eq!(
        only_proxy(&cfg, "b.example.com").backends[0].addr.clone(),
        Address::Ip("10.0.0.1:8080".parse().unwrap())
    );
}

#[test]
fn negated_condition_is_error() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app unless h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 5, "unless"), "{d:#?}");
}

#[test]
fn regex_acl_used_in_rule_is_error_but_unused_regex_acl_is_not() {
    let used = "frontend web\n\
                \x20   bind :8080\n\
                \x20   mode http\n\
                \x20   acl r path_reg ^/x\n\
                \x20   acl h hdr(host) -i a.example.com\n\
                \x20   use_backend app if h r\n\
                backend app\n\
                \x20   mode http\n\
                \x20   server s1 10.0.0.1:8080\n";
    let d = fail(used);
    assert!(has_error(&d, 4, "path_reg"), "{d:#?}");

    let unused = used.replace("use_backend app if h r", "use_backend app if h");
    let (_, diags) = ok(&unused);
    assert!(!diags.iter().any(|x| x.severity == Severity::Error));
}

/// `default_backend` даёт последний маршрут каждому сайту (и сайт `"*"`: см. routing.rs).
#[test]
fn default_backend_adds_catch_all_route_after_host_rules() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend api if h\n\
               \x20   default_backend fallback\n\
               backend api\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n\
               backend fallback\n\
               \x20   mode http\n\
               \x20   server s2 10.0.0.2:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert_eq!(s.routes.len(), 2);
    assert_eq!(s.routes[1].matcher.path, PathMatch::Prefix(String::new()));
    assert_eq!(
        proxy(&s.routes[1]).backends[0].addr,
        Address::Ip("10.0.0.2:8080".parse().unwrap())
    );
}

#[test]
fn rate_limit_from_stick_table_and_deny_rule_is_per_second_when_exact() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   stick-table type ip size 1m expire 5m store http_req_rate(10s)\n\
               \x20   http-request track-sc0 src\n\
               \x20   http-request deny if { sc_http_req_rate(0) gt 100 }\n\
               \x20   acl h hdr(host) -i api.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let rl = site(&cfg, "api.example.com")
        .rate_limit
        .clone()
        .expect("rate_limit");
    assert_eq!(
        rl,
        RateLimit {
            count: 10,
            period: Period::Second,
            key: RateKey::Ip
        }
    );
}

#[test]
fn rate_limit_with_ge_and_window_that_is_exact_per_minute() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   stick-table type ip size 1m expire 5m store http_req_rate(10s)\n\
               \x20   http-request track-sc0 src\n\
               \x20   acl slow sc_http_req_rate(0) ge 100\n\
               \x20   http-request deny if slow\n\
               \x20   acl h hdr(host) -i api.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    // ge 100 разрешает 99 запросов за 10 с, то есть 594 в минуту.
    assert_eq!(
        site(&cfg, "api.example.com").rate_limit,
        Some(RateLimit {
            count: 594,
            period: Period::Minute,
            key: RateKey::Ip
        })
    );
}

#[test]
fn rate_limit_inexact_window_rounds_down_per_minute_with_warning() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   stick-table type ip size 1m expire 5m store http_req_rate(7s)\n\
               \x20   http-request track-sc0 src\n\
               \x20   http-request deny if { sc_http_req_rate(0) gt 10 }\n\
               \x20   acl h hdr(host) -i api.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, diags) = ok(src);
    assert_eq!(
        site(&cfg, "api.example.com").rate_limit,
        Some(RateLimit {
            count: 85,
            period: Period::Minute,
            key: RateKey::Ip
        })
    );
    assert!(has_warning(&diags, 6, "округл"), "{diags:#?}");
}

/// `1m` с порогом `gt 60` — ровно один запрос в секунду; выбирается самая мелкая единица
/// с целым числом.
#[test]
fn rate_limit_by_header_key_uses_header_rate_key() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   stick-table type string len 64 size 1m expire 5m store http_req_rate(1m)\n\
               \x20   http-request track-sc0 hdr(x-api-key)\n\
               \x20   http-request deny if { sc_http_req_rate(0) gt 60 }\n\
               \x20   acl h hdr(host) -i api.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        site(&cfg, "api.example.com").rate_limit,
        Some(RateLimit {
            count: 1,
            period: Period::Second,
            key: RateKey::Header("x-api-key".into())
        })
    );
}

#[test]
fn deny_without_rate_criterion_is_verbatim_rule() {
    let src = http_site("    http-request deny if { src 10.0.0.0/8 }\n", "");
    let (cfg, _) = ok(&src);
    let r: Vec<&str> = site(&cfg, "a.example.com")
        .http_request
        .iter()
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(r, ["deny if { src 10.0.0.0/8 }"]);
}

#[test]
fn tcp_request_rules_are_error() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   tcp-request connection reject if { src 10.9.9.9 }\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "tcp-request"), "{d:#?}");
}

#[test]
fn unknown_directive_is_error_with_its_line() {
    let src = http_site("    frobnicate on\n", "");
    let d = fail(&src);
    assert!(has_error(&d, 6, "frobnicate"), "{d:#?}");
}

#[test]
fn unknown_global_directive_is_error() {
    let src = format!("global\n    frobnicate\n{}", http_site("", ""));
    let d = fail(&src);
    assert!(has_error(&d, 2, "frobnicate"), "{d:#?}");
}

#[test]
fn daemon_is_warning_only() {
    let src = format!("global\n    daemon\n{}", http_site("", ""));
    let (_, diags) = ok(&src);
    assert!(has_warning(&diags, 2, "daemon"), "{diags:#?}");
}

#[test]
fn undefined_env_variable_in_quotes_is_empty_and_warned() {
    let src = format!(
        "global\n    pidfile \"${{RUN_DIR}}/x.pid\"\n{}",
        http_site("", "")
    );
    let (_, diags) = ok(&src);
    assert!(has_warning(&diags, 2, "RUN_DIR"), "{diags:#?}");
}

#[test]
fn quoting_and_trailing_comments_are_handled() {
    let src = http_site("", "").replace(
        "server s1 10.0.0.1:8080",
        "server 's1' \"10.0.0.1:8080\" # comment",
    );
    let (cfg, _) = ok(&src);
    assert_eq!(only_proxy(&cfg, "a.example.com").backends.len(), 1);
}

#[test]
fn unterminated_quote_is_error() {
    let src = http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 \"10.0.0.1:8080");
    let d = fail(&src);
    assert!(has_error(&d, 8, "кавыч"), "{d:#?}");
}

#[test]
fn two_distinct_http_binds_are_error() {
    let src = "frontend a\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               frontend b\n\
               \x20   bind :9090\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i b.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 7, "HTTP"), "{d:#?}");
}

/// Огромный порог не должен ни паниковать на переполнении, ни тихо обрезаться до u32.
#[test]
fn rate_limit_with_huge_threshold_is_error_not_overflow() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   stick-table type ip size 1m expire 5m store http_req_rate(10s)\n\
               \x20   http-request track-sc0 src\n\
               \x20   http-request deny if { sc_http_req_rate(0) gt 18446744073709551615 }\n\
               \x20   acl h hdr(host) -i api.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 6, "лимит"), "{d:#?}");
}

#[test]
fn send_proxy_of_an_http_server_becomes_its_backend_send_proxy() {
    let of = |params: &str| {
        let src = http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}"));
        only_proxy(&ok(&src).0, "a.example.com").backends[0].send_proxy
    };
    assert_eq!(of("send-proxy"), ProxyProtocol::V1);
    assert_eq!(of("send-proxy-v2"), ProxyProtocol::V2);
    assert_eq!(of(""), ProxyProtocol::Off);
}

#[test]
fn disabled_server_is_kept_as_a_disabled_backend() {
    let of = |params: &str| {
        let src = http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}"));
        let (cfg, diags) = ok(&src);
        assert!(!diags.iter().any(|d| d.message.contains("отключ")), "{diags:#?}");
        only_proxy(&cfg, "a.example.com").backends[0].disabled
    };
    assert!(of("disabled"));
    assert!(!of(""));
}

#[test]
fn maxqueue_is_carried_over() {
    let src = http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 maxqueue 5");
    let (cfg, _) = ok(&src);
    assert_eq!(only_proxy(&cfg, "a.example.com").backends[0].maxqueue, 5);
}

/// The HTTP site with one server line `params` (after the address) and `backend_extra` lines.
fn with_server(params: &str, backend_extra: &str) -> String {
    http_site("", backend_extra).replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}"))
}

#[test]
fn check_ssl_and_check_send_proxy_become_the_route_health_settings() {
    let route = |src: &str| {
        let (cfg, _) = ok(src);
        only_proxy(&cfg, "a.example.com").health
    };
    let h = route(&with_server("check check-ssl check-send-proxy", "         option httpchk\n"));
    assert_eq!((h.tls, h.send_proxy), (Some(true), Some(true)));
    let h = route(&with_server("check no-check-ssl no-check-send-proxy", "         option httpchk\n"));
    assert_eq!((h.tls, h.send_proxy), (Some(false), Some(false)));
    let h = route(&with_server("check", "         option httpchk\n"));
    assert_eq!((h.tls, h.send_proxy), (None, None), "as the traffic by default");
}

#[test]
fn port_and_addr_of_a_server_are_its_check_address() {
    let (cfg, _) = ok(&with_server("check port 8081 addr 10.0.0.9", "         option httpchk\n"));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!((h.port, h.addr.map(|a| a.to_string())), (Some(8081), Some("10.0.0.9".into())));
    // `port` is the check port, so the server address keeps its own port: a bare address is an error.
    let d = fail(&http_site("", "         option httpchk\n").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1 port 8081 check"));
    assert!(has_error(&d, 9, "порта"), "{d:#?}");
}

/// As in the usual configuration for Patroni: for the TCP listener, by `default-server`.
#[test]
fn on_marked_down_and_up_are_carried_over() {
    let (cfg, _) = ok(
        "listen db\n    mode tcp\n    bind :5432\n    default-server on-marked-down shutdown-sessions\n    server a 10.0.0.1:5432 on-marked-up shutdown-backup-sessions\n    server b 10.0.0.2:5432 backup\n",
    );
    let of: Vec<_> = cfg.tcp[0].backends.iter().map(|b| (b.shutdown_when_down, b.shutdown_backups_when_up)).collect();
    assert_eq!(of, [(true, true), (true, false)]);
    let wrong = fail(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 on-marked-down reboot"));
    assert!(wrong.iter().any(|d| d.message.contains("shutdown-sessions")), "{wrong:#?}");
}

/// The first server of the backend, from the HTTP site with `params` on its line and `extra` lines
/// (`default-server`) before it.
fn server_with(params: &str, extra: &str) -> Backend {
    let src = http_site("", extra).replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}"));
    let (cfg, _) = ok(&src);
    only_proxy(&cfg, "a.example.com").backends[0].clone()
}

/// The error messages of a configuration that must not convert.
fn errors_of(src: &str) -> Vec<String> {
    fail(src).into_iter().filter(|d| d.severity == Severity::Error).map(|d| d.message).collect()
}

#[test]
fn send_proxy_negations_undo_default_server_and_v2_wins_as_in_haproxy() {
    let v2 = "         default-server send-proxy-v2\n";
    assert_eq!(server_with("no-send-proxy-v2", v2).send_proxy, ProxyProtocol::Off);
    assert_eq!(server_with("send-proxy", v2).send_proxy, ProxyProtocol::V2, "the v2 flag still wins");
    let v1 = "         default-server send-proxy\n";
    assert_eq!(server_with("no-send-proxy", v1).send_proxy, ProxyProtocol::Off);
    assert_eq!(server_with("send-proxy-v2", v1).send_proxy, ProxyProtocol::V2);
    assert_eq!(server_with("no-send-proxy-v2-ssl", v2).send_proxy, ProxyProtocol::Off, "clears the v2 flag");
}

#[test]
fn what_a_proxy_v2_header_says_besides_the_addresses() {
    let b = server_with("send-proxy-v2-ssl-cn proxy-v2-options ssl-cipher,authority,crc32c set-proxy-v2-tlv-fmt(0x20) %[src] set-proxy-v2-tlv-fmt(225) \"a b\"", "");
    let v2 = b.proxy_v2.expect("fields");
    assert_eq!(b.send_proxy, ProxyProtocol::V2);
    assert!(v2.tls && v2.tls_cn && v2.tls_cipher && v2.authority && v2.checksum);
    assert!(!v2.cert_sig_alg && !v2.cert_key_alg && !v2.unique_id);
    let fields: Vec<_> = v2.fields.iter().map(|(kind, f)| (*kind, f.text.as_str())).collect();
    assert_eq!(fields, [(0x20, "%[src]"), (225, "a b")]);
    // Of default-server they are kept, and the header is undone as a whole.
    let all = "         default-server send-proxy-v2 proxy-v2-options cert-key,cert-sig,unique-id\n";
    let v2 = server_with("", all).proxy_v2.expect("fields");
    assert!(v2.tls && v2.cert_key_alg && v2.cert_sig_alg && v2.unique_id && !v2.tls_cn);
    let off = server_with("no-send-proxy-v2", all);
    assert_eq!((off.send_proxy, off.proxy_v2), (ProxyProtocol::Off, None));
}

#[test]
fn options_of_a_proxy_v2_header_that_make_no_sense() {
    for (params, needle) in [
        ("proxy-v2-options ssl,nonsense", "nonsense"),
        ("proxy-v2-options", "proxy-v2-options"),
        ("set-proxy-v2-tlv-fmt(256) x", "set-proxy-v2-tlv-fmt(256)"),
        ("set-proxy-v2-tlv-fmt x", "set-proxy-v2-tlv-fmt"),
        ("set-proxy-v2-tlv-fmt(3) x", "crc32c"),
        ("set-proxy-v2-tlv-fmt(0x20)", "формат"),
    ] {
        let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 send-proxy-v2 {params}")));
        assert!(e.iter().any(|m| m.contains(needle)), "{params}: {e:?}");
    }
}

#[test]
fn backup_negation_undoes_default_server() {
    assert!(server_with("", "         default-server backup\n").backup);
    assert!(!server_with("no-backup", "         default-server backup\n").backup);
}

#[test]
fn ssl_reuse_and_verifyhost_are_route_settings_of_the_tls_servers() {
    assert!(server_with("ssl", "").tls);
    let site = |params: &str| {
        let src = http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 ssl {params}"));
        let (cfg, _) = ok(&src);
        only_proxy(&cfg, "a.example.com").backend_tls
    };
    assert!(site("").session_reuse);
    assert!(!site("no-ssl-reuse").session_reuse);
    assert!(site("no-ssl-reuse ssl-reuse").session_reuse);
    assert_eq!(site("verifyhost api.example.com").verify_host.as_deref(), Some("api.example.com"));
    assert_eq!(site("verifyhost api.example.com no-verifyhost").verify_host, None);
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl verifyhost bad_name!"));
    assert!(e.iter().any(|m| m.contains("verifyhost")), "{e:?}");
}

#[test]
fn tls_versions_of_a_server_become_the_route_range() {
    let range = |params: &str| {
        let src = http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 ssl {params}"));
        let (cfg, _) = ok(&src);
        let t = only_proxy(&cfg, "a.example.com").backend_tls;
        (t.min_version, t.max_version)
    };
    assert_eq!(range(""), (TlsVersion::Tls12, TlsVersion::Tls13));
    assert_eq!(range("no-tlsv13"), (TlsVersion::Tls12, TlsVersion::Tls12));
    assert_eq!(range("no-tlsv12"), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(range("force-tlsv13"), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(range("force-tlsv12"), (TlsVersion::Tls12, TlsVersion::Tls12));
    assert_eq!(range("no-sslv3 no-tlsv10 no-tlsv11"), (TlsVersion::Tls12, TlsVersion::Tls13), "never spoken: nothing to undo");
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl no-tlsv13 no-tlsv12"));
    assert!(e.iter().any(|m| m.contains("ни одной версии")), "{e:?}");
}

#[test]
fn tls_1_0_1_1_and_ssl3_asked_for_are_refused_by_name() {
    for word in ["force-sslv3", "force-tlsv10", "force-tlsv11"] {
        let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 ssl {word}")));
        assert!(e.iter().any(|m| m.contains(word)), "{word}: {e:?}");
    }
}

#[test]
fn max_reuse_is_carried_over_per_server() {
    assert_eq!(server_with("max-reuse 3", "").max_reuse, Some(3));
    assert_eq!(server_with("max-reuse -1", "").max_reuse, None);
    assert_eq!(server_with("", "         default-server max-reuse 0\n").max_reuse, Some(0));
    assert_eq!(server_with("max-reuse -1", "         default-server max-reuse 0\n").max_reuse, None);
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 max-reuse -2"));
    assert!(e.iter().any(|m| m.contains("max-reuse")), "{e:?}");
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 max-reuse 2 proto h2"));
    assert!(e.iter().any(|m| m.contains("proto h2")), "{e:?}");
}

#[test]
fn the_name_for_tls_comes_from_the_host_unless_something_else_is_said() {
    let of = |params: &str| {
        let (config, told) = ok(&http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {params}")));
        let sni = only_proxy(&config, "a.example.com").backend_tls.sni.clone();
        (sni, told.iter().any(|d| d.message.contains("no-sni-auto")))
    };
    let of_host = Some(Sni::Format("%[req.hdr(host),host_only]".into()));
    // Only a config that says nothing is told that its certificates are checked for that name.
    assert_eq!(of("ssl"), (of_host.clone(), true));
    assert_eq!(of("ssl sni-auto"), (of_host.clone(), false));
    assert_eq!(of("ssl verify none"), (of_host, false));
    assert_eq!(of("ssl no-sni-auto"), (None, false));
    assert_eq!(of("ssl sni str(A.Example)"), (Some(Sni::Name("a.example".into())), false));
    assert_eq!(of("ssl sni ssl_fc_sni"), (Some(Sni::Format("%[ssl_fc_sni]".into())), false));
    assert_eq!(of("ssl sni req.hdr(host),lower"), (Some(Sni::Format("%[req.hdr(host),lower]".into())), false));

    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl sni no_such_fetch"));
    assert!(e.iter().any(|m| m.contains("sni") && m.contains("no_such_fetch")), "{e:?}");
}

/// A check goes by the `Host` that it sends (`check-sni-auto`); one that has no name at all could
/// not check the certificate.
#[test]
fn a_check_over_tls_needs_a_name() {
    let of = |params: &str, more: &str| http_site("", more).replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 ssl check {params}"));
    let host = "    option httpchk\n    http-check send meth GET uri / ver HTTP/1.1 hdr Host a.example\n";
    let refused = |cfg: String| errors_of(&cfg).iter().any(|m| m.contains("check-sni"));
    assert!(refused(of("", "")) && refused(of("no-check-sni-auto", host)));
    for (params, more) in [("", host), ("check-sni a.example", ""), ("verify none", ""), ("no-check-ssl", ""), ("sni str(a.example)", ""), ("no-sni-auto", "")] {
        ok(&of(params, more));
    }
    let (config, _) = ok(&of("no-check-sni-auto verify none", host));
    assert_eq!(only_proxy(&config, "a.example.com").health.sni.as_deref(), Some("10.0.0.1"));
}

#[test]
fn keys_that_cannot_act_here_are_errors_not_silence() {
    for word in ["id 7", "guid abc", "npn h2", "pool-low-conn 4", "pool-conn-name x", "ws h3"] {
        let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {word}")));
        assert!(!e.is_empty(), "{word} must be an error");
    }
}

#[test]
fn ws_chooses_the_protocol_of_a_websocket() {
    assert!(server_with("proto h2 ws h1", "").websocket_h1);
    for word in ["ws auto", "ws h2"] {
        assert!(!server_with(&format!("proto h2 {word}"), "").websocket_h1, "{word}");
    }
}

#[test]
fn alpn_takes_h2_and_http11_and_nothing_else() {
    assert!(server_with("alpn h2,http/1.1", "").http2);
    assert!(!server_with("alpn http/1.1", "").http2);
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 alpn spdy/3"));
    assert!(e.iter().any(|m| m.contains("spdy/3")), "{e:?}");
    // HAProxy has no-alpn for binds only: on a server line it is an unknown keyword there too.
    let e = errors_of(&http_site("", "").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 no-alpn"));
    assert!(e.iter().any(|m| m.contains("no-alpn")), "{e:?}");
}

#[test]
fn enabled_undoes_default_server_disabled() {
    assert!(server_with("", "         default-server disabled\n").disabled);
    assert!(!server_with("enabled", "         default-server disabled\n").disabled);
}

/// Servers of one backend may differ in all that TLS has.
#[test]
fn servers_that_differ_in_tls_keep_their_own_settings() {
    let servers = "server s1 10.0.0.1:443 ssl ca-file /etc/a.pem sni str(one.example)\n    \
                   server s2 10.0.0.2:443 ssl verify none no-sni-auto crt /etc/c.pem\n    \
                   server s3 10.0.0.3:80\n    server s4 app.example:443 ssl no-sni-auto";
    let (config, told) = ok(&http_site("", "").replace("server s1 10.0.0.1:8080", servers));
    let p = only_proxy(&config, "a.example.com");
    assert_eq!(p.backend_tls, BackendTls::default());
    let own: Vec<_> = p.backends.iter().map(|b| (b.tls, b.own_tls.as_deref().cloned())).collect();
    let named = BackendTls { ca: Some("/etc/a.pem".into()), sni: Some(Sni::Name("one.example".into())), ..BackendTls::default() };
    let shown = BackendTls { verify: false, cert: Some("/etc/c.pem".into()), key: Some("/etc/c.pem".into()), ..BackendTls::default() };
    assert_eq!(own, [(true, Some(named.clone())), (true, Some(shown)), (false, None), (true, None)]);
    assert!(told.iter().any(|d| d.message.contains("verify none")));

    // What they agree on is said once.
    let servers = "server s1 10.0.0.1:443 ssl ca-file /etc/a.pem sni str(one.example)\n    \
                   server s2 10.0.0.2:443 ssl ca-file /etc/a.pem sni str(one.example)";
    let (config, _) = ok(&http_site("", "").replace("server s1 10.0.0.1:8080", servers));
    let p = only_proxy(&config, "a.example.com");
    assert_eq!(p.backend_tls, named);
    assert!(p.backends.iter().all(|b| b.own_tls.is_none()));
}
