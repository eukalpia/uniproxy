//! `check-proto` and `check-alpn` of servers: HTTP/2 for an HTTP check, per server where the
//! servers of a backend differ.

use crate::common::*;
use uniproxy_import::Severity;

fn app(backend: &str, servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}{servers}"
    )
}

#[test]
fn check_proto_h2_makes_the_http_check_http2() {
    let src = app("    option httpchk GET /up\n", "    server s1 10.0.0.1:8080 check check-proto h2\n    server s2 10.0.0.2:8080 check check-proto h2\n");
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert!(p.health.h2);
    assert!(p.backends.iter().all(|b| b.check.is_none()), "the same for every server stays on the route");
}

#[test]
fn check_alpn_is_what_the_tls_of_the_checks_offers() {
    let src = app("    option httpchk GET /up\n", "    server s1 10.0.0.1:8080 check check-alpn h2,http/1.1\n    server s2 10.0.0.2:8080 check check-alpn h2,http/1.1\n");
    let h = only_proxy(&ok(&src).0, "a.example.com").health;
    assert_eq!((h.alpn.as_deref(), h.h2), (Some("h2,http/1.1"), false), "the server chooses");
    // For a check of bytes as well, and any protocol; a server keeps what is its own.
    let src = app("    option tcp-check\n", "    server s1 10.0.0.1:8080 check check-ssl verify none check-alpn imap\n    server s2 10.0.0.2:8080 check check-ssl verify none\n");
    let p = only_proxy(&ok(&src).0, "a.example.com");
    assert_eq!((p.health.alpn.as_deref(), p.backends[0].check.as_ref().unwrap().alpn.as_deref()), (None, Some("imap")));
    let d = fail(&app("", "    server s1 10.0.0.1:8080 check check-alpn h2,,x\n"));
    assert!(has_error(&d, 8, "check-alpn"), "{d:#?}");
}

#[test]
fn check_reuse_pool_keeps_the_connection_of_an_http_check() {
    let of = |check: &str, params: &str| only_proxy(&ok(&app(check, &format!("    server s1 10.0.0.1:8080 check {params}\n"))).0, "a.example.com").health.reuse;
    let http = "    option httpchk GET /up\n";
    assert!(of(http, "check-reuse-pool check-pool-conn-name app"));
    assert!(!of(http, "check-reuse-pool no-check-reuse-pool"));
    // HAProxy says nothing of it either where it has no use.
    assert!(!of("    option tcp-check\n", "check-reuse-pool"));
    let two = "    option httpchk\n    http-check connect\n    http-check send uri /a\n    http-check expect status 200\n    http-check connect\n    http-check send uri /b\n";
    assert!(!of(two, "check-reuse-pool"));
}

#[test]
fn a_server_with_http1_among_http2_ones_keeps_its_own_protocol() {
    let src = app(
        "    option httpchk GET /up\n",
        "    server s1 10.0.0.1:8080 check check-proto h2\n    server s2 10.0.0.2:8080 check check-proto h2\n    server s3 10.0.0.3:8080 check check-proto h1\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert!(p.health.h2);
    assert_eq!(p.backends[2].check.as_ref().unwrap().h2, Some(false));
}

#[test]
fn check_proto_h2_on_a_tcp_check_is_a_warning() {
    let src = app("    option tcp-check\n", "    server s1 10.0.0.1:8080 check check-proto h2\n");
    let (cfg, d) = ok(&src);
    assert!(!only_proxy(&cfg, "a.example.com").health.h2);
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("check-proto h2")), "{d:#?}");
}

#[test]
fn an_unknown_check_proto_is_an_error_at_its_line() {
    let src = app("    option httpchk GET /up\n", "    server s1 10.0.0.1:8080 check check-proto spdy\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "check-proto"), "{d:#?}");
}
