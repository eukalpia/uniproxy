//! The `comment` of a connection of a check: HAProxy gives the comment before a connect (or the
//! one written after it) to that connect, and its failure says it. The first connection keeps it
//! in the check itself, the later ones in their links.

use crate::common::*;

fn http_app(backend: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}    server s1 10.0.0.1:8080 check\n"
    )
}

fn tcp_app(backend: &str) -> String {
    format!(
        "frontend mail\n\
         \x20   bind :2525\n\
         \x20   mode tcp\n\
         \x20   default_backend mx\n\
         backend mx\n\
         \x20   mode tcp\n\
         {backend}    server m1 10.0.0.5:25 check\n"
    )
}

#[test]
fn http_check_comment_before_the_first_connect_is_its_comment() {
    let backend = "    option httpchk GET /ready\n\
                   \x20   http-check comment first-wait\n\
                   \x20   http-check connect\n\
                   \x20   http-check send meth GET uri /ready\n\
                   \x20   http-check expect status 200\n";
    let (cfg, diags) = ok(&http_app(backend));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.comment.as_deref(), Some("first-wait"));
    assert!(h.then.is_empty());
    assert!(!diags.iter().any(|d| d.message.contains("connect")), "{diags:#?}");
}

#[test]
fn http_connect_own_comment_wins_over_the_one_before_it() {
    let backend = "    option httpchk GET /ready\n\
                   \x20   http-check comment before\n\
                   \x20   http-check connect comment own\n\
                   \x20   http-check send meth GET uri /ready\n";
    let h = only_proxy(&ok(&http_app(backend)).0, "a.example.com").health;
    assert_eq!(h.comment.as_deref(), Some("own"));
}

#[test]
fn tcp_check_comment_before_the_first_connect_is_its_comment() {
    let backend = "    option tcp-check\n\
                   \x20   tcp-check comment dial\n\
                   \x20   tcp-check connect\n\
                   \x20   tcp-check send PING\n\
                   \x20   tcp-check expect string PONG\n";
    let (cfg, _) = ok(&tcp_app(backend));
    assert_eq!(cfg.tcp[0].pool.health.comment.as_deref(), Some("dial"));
}

#[test]
fn a_comment_before_a_later_connect_is_its_link_comment() {
    let backend = "    option tcp-check\n\
                   \x20   tcp-check connect\n\
                   \x20   tcp-check send PING\n\
                   \x20   tcp-check comment second\n\
                   \x20   tcp-check connect port 2526\n\
                   \x20   tcp-check send PONG\n";
    let (cfg, _) = ok(&tcp_app(backend));
    let h = &cfg.tcp[0].pool.health;
    assert_eq!(h.comment, None);
    assert_eq!(h.then.len(), 1);
    assert_eq!(h.then[0].connect.comment.as_deref(), Some("second"));
}
