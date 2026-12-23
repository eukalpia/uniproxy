//! `tcp-request` и `acl` TCP-фронтенда → `tcp.acls` и `tcp.tcp_request`.

use crate::common;

use common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}
use uniproxy_import::Severity;

fn tcp(rules: &str) -> String {
    format!(
        "frontend pg\n\
        \x20   bind :5432\n\
        \x20   mode tcp\n\
        {rules}\
        \x20   default_backend db\n\
backend db\n\
        \x20   mode tcp\n\
        \x20   server d1 10.0.0.5:5432\n"
    )
}

#[test]
fn tcp_request_lines_map_in_order_with_their_acl() {
    let src = tcp("    acl tls req.ssl_hello_type 1\n\
        \x20   tcp-request inspect-delay 5s\n\
        \x20   tcp-request content accept if tls\n\
        \x20   tcp-request content reject\n");
    let (cfg, _) = ok(&src);
    let l = &cfg.tcp[0];
    assert_eq!(
        texts(&l.tcp_request),
        [
            "inspect-delay 5s",
            "content accept if tls",
            "content reject"
        ]
    );
    assert_eq!(l.acls.len(), 1);
    assert_eq!(l.acls[0].name, "tls");
    assert_eq!(l.acls[0].body.text, "req.ssl_hello_type 1");
}

#[test]
fn tcp_request_in_http_frontend_is_error() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   tcp-request connection reject\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 4),
        "{d:#?}"
    );
}

#[test]
fn unknown_tcp_request_keyword_is_error_with_line() {
    let d = fail(&tcp("    tcp-request frobnicate reject\n"));
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 4),
        "{d:#?}"
    );
}

#[test]
fn tcp_request_rule_with_missing_acl_is_error_with_line() {
    let d = fail(&tcp("    tcp-request content accept if nope\n"));
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 4),
        "{d:#?}"
    );
}
