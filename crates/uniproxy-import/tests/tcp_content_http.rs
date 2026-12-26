//! `tcp-request content` and `tcp-response content` in `mode http`, and in a backend of `mode tcp`:
//! what HAProxy runs on the content of a connection becomes the first HTTP rules of the site or the
//! route, and the rules that cannot mean the same there are errors at their lines.

use crate::common;
use common::*;
use uniproxy_config::model::{Config, Route};

const BACKENDS: &str = "backend app\n    mode http\n    server s1 10.0.0.1:80\n";

fn site_rules(cfg: &Config) -> Vec<String> {
    cfg.sites[0].http_request.iter().map(|r| r.text.clone()).collect()
}

fn route_of(cfg: &Config) -> &Route {
    &cfg.sites[0].routes[0]
}

fn http_front(rules: &str) -> String {
    format!("frontend web\n    mode http\n    bind :8080\n{rules}    default_backend app\n{BACKENDS}")
}

#[test]
fn tcp_request_content_in_a_http_frontend_runs_before_the_site_rules() {
    let src = http_front("    tcp-request content set-var(txn.s) src\n    tcp-request content reject if { src 10.0.0.9 }\n    http-request set-var(txn.x) str(a)\n");
    let (cfg, _) = ok(&src);
    assert_eq!(site_rules(&cfg), ["set-var(txn.s) src", "reject if { src 10.0.0.9 }", "set-var(txn.x) str(a)"]);
}

#[test]
fn accept_ends_the_content_rules_and_negates_its_condition_for_the_rules_behind() {
    let src = http_front("    tcp-request content accept if { src 10.0.0.0/8 }\n    tcp-request content reject\n");
    let (cfg, _) = ok(&src);
    assert_eq!(site_rules(&cfg), ["reject unless { src 10.0.0.0/8 }"]);
}

#[test]
fn an_accept_with_nothing_behind_it_is_left_out() {
    let (cfg, _) = ok(&http_front("    tcp-request content accept if { src 10.0.0.0/8 }\n"));
    assert!(site_rules(&cfg).is_empty());
}

#[test]
fn inspect_delay_is_left_out_without_a_message() {
    let (cfg, diags) = ok(&http_front("    tcp-request inspect-delay 5s\n    tcp-request content reject if { src 1.1.1.1 }\n"));
    assert_eq!(site_rules(&cfg), ["reject if { src 1.1.1.1 }"]);
    assert!(!diags.iter().any(|d| d.message.contains("inspect")), "{diags:#?}");
}

#[test]
fn a_condition_that_is_only_wait_end_is_dropped() {
    let (cfg, _) = ok(&http_front("    tcp-request content reject if WAIT_END\n"));
    assert_eq!(site_rules(&cfg), ["reject"]);
}

#[test]
fn a_rule_that_reads_the_payload_is_an_error_at_its_line() {
    let src = http_front("    tcp-request content reject if { req.payload(0,4) -m bin 47455420 }\n");
    let errs = fail(&src);
    assert!(has(&errs, uniproxy_import::Severity::Error, 4, "содержимое"), "{errs:#?}");
}

/// The conditions of the rules behind some `accept`, with the ACLs `a` to `d`.
fn behind(rules: &str) -> Vec<String> {
    let acls: String = ["a", "b", "c", "d"].iter().map(|n| format!("    acl {n} hdr(x-{n}) -m found\n")).collect();
    let lines: String = rules.split("; ").map(|r| format!("    tcp-request content {r}\n")).collect();
    let (cfg, _) = ok(&http_front(&format!("{acls}{lines}")));
    site_rules(&cfg)
}

/// Whether the rules `converted` reject a request for which a, b, c and d are as in `on`.
fn rejects(converted: &[String], on: [bool; 4]) -> bool {
    let is = |term: &str| {
        let name = term.trim_start_matches('!');
        on[usize::from(name.as_bytes()[0] - b'a')] == term.len().abs_diff(name.len()).is_multiple_of(2)
    };
    let holds = |cond: &str| cond.split(" || ").any(|group| group.split(' ').all(is));
    converted.iter().any(|rule| match rule.strip_prefix("reject").unwrap().trim() {
        "" => true,
        cond => match cond.split_once(' ').unwrap() {
            ("if", c) => holds(c),
            (_, c) => !holds(c),
        },
    })
}

#[test]
fn the_rules_behind_an_accept_run_exactly_when_haproxy_would_run_them() {
    type Rejected = fn([bool; 4]) -> bool;
    let cases: [(&str, Rejected); 9] = [
        ("accept if a !b; reject if c || d", |[a, b, c, d]| (c || d) && !(a && !b)),
        ("accept if a || b; reject", |[a, b, ..]| !(a || b)),
        ("accept if a or !b; reject if c !d", |[a, b, c, d]| c && !d && !(a || !b)),
        ("accept if a b; reject unless c || d", |[a, b, c, d]| !(c || d) && !(a && b)),
        ("accept unless a b; reject", |[a, b, ..]| a && b),
        ("accept unless a || b; reject if c || !d", |[a, b, c, d]| (a || b) && (c || !d)),
        ("accept unless a; reject unless c d", |[a, _, c, d]| a && !(c && d)),
        ("accept if a; accept unless b; reject if c", |[a, b, c, _]| c && !a && b),
        ("reject if d; accept if a; reject if b; accept; reject", |[a, b, _, d]| d || (b && !a)),
    ];
    for (rules, expected) in cases {
        let converted = behind(rules);
        for bits in 0..16 {
            let on = [0, 1, 2, 3].map(|i| bits >> i & 1 == 1);
            assert_eq!(rejects(&converted, on), expected(on), "{rules}: {converted:?} for {on:?}");
        }
    }
}

#[test]
fn a_condition_that_would_become_very_long_is_an_error_at_its_line() {
    let many = |n: usize| (0..n).map(|i| format!("{{ src 10.0.0.{i} }}")).collect::<Vec<_>>().join(" ");
    let src = http_front(&format!("    tcp-request content accept if {}\n    tcp-request content reject if {{ src 1.1.1.1 }}\n", many(33)));
    let errs = fail(&src);
    assert!(has(&errs, uniproxy_import::Severity::Error, 5, "32"), "{errs:#?}");
}

#[test]
fn a_backend_of_http_keeps_its_content_rules_in_front_of_its_route() {
    let src = "frontend web\n    mode http\n    bind :8080\n    default_backend app\nbackend app\n    mode http\n    tcp-request content set-var(txn.z) src\n    http-request set-var(txn.y) str(b)\n    server s1 10.0.0.1:80\n";
    let (cfg, _) = ok(src);
    let rules: Vec<_> = route_of(&cfg).http_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(rules, ["set-var(txn.z) src", "set-var(txn.y) str(b)"]);
}

#[test]
fn a_backend_of_http_keeps_its_tcp_response_content_in_front_of_its_answer_rules() {
    let src = "frontend web\n    mode http\n    bind :8080\n    default_backend app\nbackend app\n    mode http\n    tcp-response content set-status 403 if { src 1.1.1.1 }\n    http-response set-header x-b 1\n    server s1 10.0.0.1:80\n";
    let (cfg, _) = ok(src);
    assert_eq!(route_of(&cfg).http_response.first().map(|r| r.text.as_str()), Some("set-status 403 if { src 1.1.1.1 }"));
}

#[test]
fn a_tcp_backend_content_rule_goes_to_the_listener_when_it_has_no_routes() {
    let src = "frontend pg\n    mode tcp\n    bind :5432\n    tcp-request content reject if { src 9.9.9.9 }\n    default_backend db\nbackend db\n    mode tcp\n    tcp-request content set-var(txn.q) src\n    server d1 10.0.0.1:5432\n";
    let (cfg, _) = ok(src);
    let texts: Vec<_> = cfg.tcp[0].tcp_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(texts, ["content reject if { src 9.9.9.9 }", "content set-var(txn.q) src"]);
}

#[test]
fn a_tcp_backend_content_rule_with_routes_is_an_error_with_a_hint() {
    let src = "frontend pg\n    mode tcp\n    bind :5432\n    use_backend db if { src 1.1.1.1 }\n    default_backend web\nbackend db\n    mode tcp\n    tcp-request content set-var(txn.q) src\n    server d1 10.0.0.1:5432\nbackend web\n    mode tcp\n    server w1 10.0.0.9:5432\n";
    let errs = fail(src);
    assert!(errs.iter().any(|d| d.message.contains("при маршрутах")), "{errs:#?}");
}

/// `use_backend be_%[...]` in a TCP frontend: a route that takes the pool of the backend the name
/// gives, and the backends that such a name can give are routes that only a name gives.
#[test]
fn a_dynamic_use_backend_in_tcp_is_a_route_that_takes_a_named_pool() {
    let src = "frontend pg\n    mode tcp\n    bind :5432\n    use_backend be_%[req.ssl_sni,lower]\n    default_backend web\nbackend be_a.example.com\n    mode tcp\n    server a 10.0.0.1:443\nbackend web\n    mode tcp\n    server w 10.0.0.9:443\n";
    let (cfg, _) = ok(src);
    let routes = &cfg.tcp[0].routes;
    assert_eq!(routes[0].use_route.as_ref().map(|u| u.text.as_str()), Some("be_%[req.ssl_sni,lower]"));
    let named = routes.iter().find(|r| r.name.as_deref() == Some("be_a.example.com")).expect("the nameable backend is a route");
    assert_eq!(named.by_name, uniproxy_config::model::ByName::Only);
}

/// Only blanks and tabs part the words of haproxy.cfg.
#[test]
fn letters_that_look_like_blanks_are_letters() {
    for odd in ["\u{a0}", "\u{3000}", "\u{2003}if\u{2003}", "é\u{85}"] {
        let src = format!("frontend web\n    bind :80\n    mode http\n    tcp-request content reject {odd}if x{odd} if {{ src 10.0.0.1 }}\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n");
        // (HAProxy knows no such word, and neither does UniProxy.)
        assert!(has_error(&fail(&src), 4, ""), "{odd:?}");
    }
}

/// An `if` in quotes is no condition.
#[test]
fn a_string_with_an_if_in_it_stays_whole() {
    let src = "frontend web\n    bind :80\n    mode http\n    tcp-request content accept if { src 10.0.0.1 }\n    tcp-request content set-var-fmt(txn.a) \"if  this\"\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n";
    let (cfg, _) = ok(src);
    assert_eq!(site(&cfg, "*").http_request[0].text, "set-var-fmt(txn.a) \"if  this\" unless { src 10.0.0.1 }");
}

/// The queue belongs to the backend, and the priority to the request, wherever the rule stands.
#[test]
fn the_priority_in_the_queue_goes_with_the_request() {
    let front = "    tcp-request content set-priority-class int(-5) if { src 10.0.0.0/8 }\n    http-request set-priority-offset int(500) if { path_beg /slow }\n";
    let src = format!("frontend web\n    mode http\n    bind :8080\n{front}    default_backend app\nbackend app\n    mode http\n    http-request set-priority-class int(3)\n    server s1 10.0.0.1:80 maxconn 5\n");
    let (cfg, _) = ok(&src);
    assert_eq!(site_rules(&cfg), ["set-priority-class int(-5) if { src 10.0.0.0/8 }", "set-priority-offset int(500) if { path_beg /slow }"]);
    let route: Vec<_> = route_of(&cfg).http_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(route, ["set-priority-class int(3)"]);
}

#[test]
fn a_tcp_listener_keeps_its_rule_of_the_priority() {
    let (cfg, _) = ok("listen db\n    mode tcp\n    bind :5432\n    tcp-request content set-priority-class int(-5) if { src 10.0.0.0/8 }\n    server s1 10.0.0.1:5432 maxconn 5\n");
    let rules: Vec<_> = cfg.tcp[0].tcp_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(rules, ["content set-priority-class int(-5) if { src 10.0.0.0/8 }"]);
}
