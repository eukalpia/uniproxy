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
fn check_alpn_with_h2_is_the_same_as_check_proto_h2() {
    let src = app("    option httpchk GET /up\n", "    server s1 10.0.0.1:8080 check check-alpn h2,http/1.1\n    server s2 10.0.0.2:8080 check check-alpn h2,http/1.1\n");
    assert!(only_proxy(&ok(&src).0, "a.example.com").health.h2);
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
