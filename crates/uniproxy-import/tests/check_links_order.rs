//! The order of the rules of a check list, as HAProxy's tcpcheck.c checks it: each error is at
//! the line of the rule that breaks the order, with the words of the source.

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

/// The diagnostics of a list that HAProxy refuses at `rule` (a line that starts with it).
fn refused(src: &str, rule: &str, needle: &str) {
    let d = fail(src);
    // The last line of the rule: the one that breaks the order, after the ones that are right.
    let line = src.lines().enumerate().filter(|(_, l)| l.starts_with(rule)).map(|(i, _)| i + 1).last().unwrap();
    assert!(has_error(&d, line, needle), "ожидалась ошибка \"{needle}\" на строке {line}: {d:#?}");
}

#[test]
fn expect_right_after_connect_is_missing_its_send() {
    // tcpcheck_add_http_rule: "unable to add http-check expect rule (missing send rule)."
    refused(
        &http_app("    option httpchk GET /up\n    http-check connect\n    http-check expect status 200\n"),
        "    http-check expect",
        "unable to add http-check expect rule (missing send rule).",
    );
}

#[test]
fn send_after_an_expect_is_missing_its_connect() {
    // "unable to add http-check send rule (missing connect rule)."
    refused(
        &http_app("    option httpchk GET /up\n    http-check expect status 200\n    http-check send uri /b\n"),
        "    http-check send",
        "unable to add http-check send rule (missing connect rule).",
    );
}

#[test]
fn send_after_a_send_is_missing_its_connect() {
    refused(
        &http_app(
            "    http-check connect\n    http-check send meth GET uri /a\n    http-check expect status 200\n    http-check connect\n    http-check send uri /b\n    http-check send uri /c\n",
        ),
        "    http-check send uri /c",
        "unable to add http-check send rule (missing connect rule).",
    );
}

#[test]
fn connect_after_a_send_is_missing_its_expect() {
    // The implicit send is merged into the first explicit send, which then follows the connect;
    // the second connect finds a send with no expect after it.
    refused(
        &http_app("    option httpchk GET /up\n    http-check connect\n    http-check send uri /b\n    http-check connect\n"),
        "    http-check connect",
        "unable to add http-check connect rule (missing expect rule).",
    );
}

#[test]
fn connect_after_an_expect_is_fine_and_a_connect_after_a_connect_is_missing_its_expect() {
    refused(
        &http_app("    option httpchk GET /up\n    http-check connect\n    http-check connect\n"),
        "    http-check connect",
        "unable to add http-check connect rule (missing expect rule).",
    );
}

#[test]
fn a_send_before_the_first_connect_is_refused_at_the_connect() {
    // parse_tcpcheck_connect: "first step MUST also be a 'connect', optionally preceded by ..."
    refused(
        &tcp_app("    option tcp-check\n    tcp-check send PING\n    tcp-check connect\n"),
        "    tcp-check connect",
        "first step MUST also be a 'connect'",
    );
}

#[test]
fn an_expect_before_the_first_connect_is_refused_at_the_connect() {
    refused(
        &tcp_app("    option tcp-check\n    tcp-check expect string +OK\n    tcp-check connect\n"),
        "    tcp-check connect",
        "first step MUST also be a 'connect'",
    );
}

#[test]
fn set_var_after_a_send_and_before_its_expect_is_for_the_next_request_and_warned_when_none() {
    let src = http_app(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /a\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect\n\
         \x20   http-check send uri /b\n\
         \x20   http-check set-var(check.n) int(1)\n\
         \x20   http-check expect status 204\n",
    );
    let (_, d) = ok(&src);
    let line = line_of(&src, "    http-check set-var");
    assert!(has_warning(&d, line, "no request follows it"), "{d:#?}");
}

#[test]
fn a_comment_or_a_set_var_between_connect_and_send_is_not_a_step() {
    // The comment and the variable are transparent to the order: the send is still right after
    // the connect.
    let src = http_app(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /a\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect\n\
         \x20   http-check comment second\n\
         \x20   http-check set-var(check.n) int(1)\n\
         \x20   http-check send uri /b\n\
         \x20   http-check expect status 204\n",
    );
    let (cfg, _) = ok(&src);
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.then[0].probe.vars.len(), 1);
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}
