//! Маршрутизация по хосту: несколько бэкендов, default_backend, порядок и дубликаты.

use crate::common;
use common::*;
use uniproxy_config::model::*;

const TWO_HOSTS: &str = "frontend web\n\
    \x20   bind :8080\n\
    \x20   mode http\n\
    \x20   acl host_a hdr(host) -i a.example.com\n\
    \x20   acl host_b hdr(host) -i b.example.com\n\
    \x20   use_backend api if host_a\n\
    \x20   use_backend shop if host_b\n\
    \x20   default_backend fallback\n\
    backend api\n\
    \x20   mode http\n\
    \x20   balance leastconn\n\
    \x20   server a1 10.0.1.1:8080\n\
    \x20   server a2 10.0.1.2:8080\n\
    backend shop\n\
    \x20   mode http\n\
    \x20   server b1 10.0.2.1:8080\n\
    backend fallback\n\
    \x20   mode http\n\
    \x20   server w1 10.0.3.1:8080\n";

#[test]
fn host_acl_routes_to_two_backends_and_default_backend() {
    let (cfg, _) = ok(TWO_HOSTS);
    assert_eq!(hosts(&cfg), ["a.example.com", "b.example.com", "*"]);
    let rest = site(&cfg, "*");
    assert_eq!(rest.routes.len(), 1, "остальные хосты: только default_backend");
    assert_eq!(proxy(&rest.routes[0]).backends[0].addr, Address::Ip("10.0.3.1:8080".parse().unwrap()));
    let a = site(&cfg, "a.example.com");
    assert_eq!(a.routes.len(), 2);
    assert_eq!(proxy(&a.routes[0]).backends.len(), 2);
    assert_eq!(proxy(&a.routes[0]).balance, Balance::LeastConn);
    assert_eq!(
        proxy(&a.routes[1]).backends[0].addr,
        Address::Ip("10.0.3.1:8080".parse().unwrap())
    );
    let b = site(&cfg, "b.example.com");
    assert_eq!(
        proxy(&b.routes[0]).backends[0].addr,
        Address::Ip("10.0.2.1:8080".parse().unwrap())
    );
    assert_eq!(
        proxy(&b.routes[1]).backends[0].addr,
        Address::Ip("10.0.3.1:8080".parse().unwrap())
    );
}

#[test]
fn sites_keep_declaration_order_of_first_appearance() {
    let src = TWO_HOSTS.replace(
        "    use_backend api if host_a\n    use_backend shop if host_b\n",
        "    use_backend shop if host_b\n    use_backend api if host_a\n",
    );
    let (cfg, _) = ok(&src);
    assert_eq!(hosts(&cfg), ["b.example.com", "a.example.com", "*"]);
}

#[test]
fn identical_routes_are_deduplicated() {
    let src = TWO_HOSTS.replace(
        "    use_backend shop if host_b\n",
        "    use_backend api if host_a\n    use_backend shop if host_b\n",
    );
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "a.example.com").routes.len(), 2);
}

#[test]
fn unconditional_use_backend_applies_to_every_site() {
    let src = TWO_HOSTS.replace(
        "    default_backend fallback\n",
        "    use_backend fallback\n",
    );
    let (cfg, _) = ok(&src);
    for host in ["a.example.com", "b.example.com"] {
        let s = site(&cfg, host);
        assert_eq!(
            s.routes.last().unwrap().matcher.path,
            PathMatch::Prefix(String::new())
        );
    }
}

#[test]
fn redirect_rules_are_evaluated_before_use_backend_rules() {
    let src = "frontend plain\n\
               \x20   bind :80\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               \x20   http-request redirect location https://a.example.com/ code 308 if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert!(
        matches!(s.routes[0].action, Action::Redirect(_)),
        "{:?}",
        s.routes
    );
}

/// Пара фронтендов HTTP и HTTPS с одними правилами — один сайт, который отвечает на обоих портах.
#[test]
fn twin_http_and_https_frontends_become_one_site() {
    let src = "frontend http\n\
               \x20   bind :80\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               frontend https\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["a.example.com"]);
    let s = site(&cfg, "a.example.com");
    assert!(matches!(s.tls, TlsMode::Manual { .. }) && s.http == HttpMode::Serve, "{s:?}");
    // Правила разошлись: у каждого адреса остаются свои.
    let (cfg, _) = ok(&src.replace("crt /etc/ssl/a.pem\n    mode http\n    acl h", "crt /etc/ssl/a.pem\n    mode http\n    http-request deny if { path /x }\n    acl h"));
    let rules: Vec<_> = cfg.sites.iter().map(|s| (s.key().into_owned(), s.http_request.len())).collect();
    assert_eq!(rules, [("a.example.com".into(), 1), ("a.example.com@http-80".into(), 0)]);
    assert_eq!((cfg.listen.http, cfg.listen.more[0].address.to_string()), (None, ":80".into()));
}

#[test]
fn map_file_next_to_config_maps_hosts_to_backends() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   use_backend %[req.hdr(host),lower,map(hosts.map)]\n\
               backend api\n\
               \x20   mode http\n\
               \x20   server a1 10.0.1.1:8080\n\
               backend shop\n\
               \x20   mode http\n\
               \x20   server b1 10.0.2.1:8080\n";
    let c = uniproxy_import::convert(src, "haproxy.cfg", Some(&dir));
    let yaml = c.yaml.expect("yaml");
    let cfg = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml").expect("loads");
    assert_eq!(hosts(&cfg), ["a.example.com", "b.example.com"]);
}

#[test]
fn map_file_without_base_dir_is_error() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   use_backend %[req.hdr(host),lower,map(hosts.map)]\n\
               backend api\n\
               \x20   mode http\n\
               \x20   server a1 10.0.1.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "hosts.map"), "{d:#?}");
}

/// Один `acl` с несколькими шаблонами — это OR: по сайту на каждый хост, маршрут общий.
#[test]
fn one_host_acl_with_several_patterns_creates_one_site_per_host() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl host_a hdr(host) -i a.com b.com\n\
               \x20   use_backend app if host_a\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["a.com", "b.com"]);
    assert_eq!(site(&cfg, "b.com").routes.len(), 1);
}

/// The names of headers have no case.
#[test]
fn a_host_is_found_however_its_header_is_written() {
    for (acl, hosts_of) in [
        ("hdr(Host) -i a.example.com", vec!["a.example.com"]),
        ("req.hdr(HOST) -i a.example.com", vec!["a.example.com"]),
        ("hdr_dom(Host) -i example.com", vec!["example.com", "*.example.com"]),
        ("hdr_end(Host) -i .example.com", vec!["*.example.com"]),
    ] {
        let (cfg, _) = ok(&format!("frontend web\n    bind :80\n    mode http\n    acl h {acl}\n    use_backend app if h\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n"));
        assert_eq!(hosts(&cfg), hosts_of, "{acl}");
        assert!(cfg.sites[0].routes[0].matcher.cond.is_none(), "{acl}");
    }
}

/// A header may be there twice, or be a list: both conditions can hold.
#[test]
fn two_values_of_one_header_stay_a_condition() {
    let route = |cond: &str| {
        let (cfg, _) = ok(&format!("frontend web\n    bind :80\n    mode http\n    use_backend app if {cond}\n    default_backend other\nbackend app\n    mode http\n    server s1 10.0.0.1:80\nbackend other\n    mode http\n    server s1 10.0.0.2:80\n"));
        site(&cfg, "*").routes[0].matcher.clone()
    };
    assert_eq!(route("{ hdr(x-a) one } { hdr(x-a) two }").cond.unwrap().text, "if { hdr(x-a) one } { hdr(x-a) two }");
    // Behind `--` everything is a pattern, also another `--`.
    let m = route("{ hdr(x-a) -- -- }");
    assert_eq!(m.headers, [("x-a".to_string(), uniproxy_config::model::ValueMatch::Exact("--".into()))]);
    // In braces an `or` is a pattern as well.
    assert_eq!(route("{ hdr(x-a) or }").headers, [("x-a".to_string(), uniproxy_config::model::ValueMatch::Exact("or".into()))]);
}
