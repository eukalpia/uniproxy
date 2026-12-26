//! `option forwardfor` as rules of the request: which header the server gets, from which clients,
//! and where the rule stands. The expected rules are HAProxy's result written for UniProxy's
//! rule engine (`http_handle_xff_header`, http_ext.c).

use crate::common::*;
use uniproxy_import::Severity;

/// A frontend and a backend; `front` and `back` are lines put into each, `defaults` before them.
fn config(defaults: &str, front: &str, back: &str) -> String {
    format!(
        "{defaults}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        {front}\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        {back}\
        \x20   http-request deny if {{ path_beg /x }}\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

/// The request rules of the route, and the warnings of the conversion. The rules must compile in
/// UniProxy's rule engine: the configuration check does not read them.
fn rules(src: &str) -> (Vec<String>, Vec<uniproxy_import::Diagnostic>) {
    let (cfg, d) = ok(src);
    let route = &site(&cfg, "*").routes[0];
    let r: Vec<String> = route.http_request.iter().map(|r| r.text.clone()).collect();
    let lines: Vec<(&str, uniproxy_rules::Pos)> =
        r.iter().map(|t| (t.as_str(), uniproxy_rules::Pos { file: "uniproxy.yaml".into(), line: 1 })).collect();
    if let Err(errors) = uniproxy_rules::RuleSet::parse(&lines, &uniproxy_acl::cond::AclSet::new(), uniproxy_rules::Phase::Request) {
        panic!("правила не компилируются: {errors:#?}\n{r:#?}");
    }
    (r, d)
}

const KEEP_NET: &str = "replace-header x-forwarded-for ^(.*)$ \\1 if { src 127.0.0.0/8 } { req.hdr(x-forwarded-for) -m found }";

#[test]
fn plain_option_writes_no_rule_and_says_what_to_do_behind_a_proxy() {
    // UniProxy writes the client's address itself; the plain form needs no rule.
    let (r, d) = rules(&config("", "        option forwardfor\n", ""));
    assert_eq!(r, ["deny if { path_beg /x }"]);
    assert!(has_warning(&d, 4, "trusted_proxies"), "{d:#?}");
    assert_eq!(d.len(), 1, "{d:#?}");
}

#[test]
fn the_plain_option_is_warned_once_per_source_line_not_per_route() {
    // The defaults line (3) and the frontend line (7) are two lines of the source: two warnings,
    // however many routes the frontend has.
    let defaults = "defaults\n    mode http\n    option forwardfor\n";
    let src = config(defaults, "        option forwardfor\n", "");
    let (_, d) = ok(&src);
    let lines: Vec<usize> = d.iter().filter(|x| x.message.contains("trusted_proxies")).map(|x| x.line).collect();
    assert_eq!(lines, [3, 7], "{d:#?}");
}

#[test]
fn except_keeps_what_the_client_sent_and_adds_nothing_from_that_network() {
    let (r, d) = rules(&config("", "        option forwardfor except 127.0.0.0/8\n", ""));
    assert_eq!(
        r,
        [
            "deny if { path_beg /x }".to_string(),
            KEEP_NET.to_string(),
            "add-header x-forwarded-for %[src] unless { src 127.0.0.0/8 }".to_string(),
        ]
    );
    assert!(has_warning(&d, 4, "except"), "{d:#?}");
}

#[test]
fn excepts_of_the_frontend_and_the_backend_both_count() {
    // HAProxy adds the header unless the source is in either network.
    let (r, _) = rules(&config("", "        option forwardfor except 127.0.0.0/8\n", "        option forwardfor except 10.0.0.0/8\n"));
    assert_eq!(
        r,
        [
            "deny if { path_beg /x }".to_string(),
            KEEP_NET.to_string(),
            "replace-header x-forwarded-for ^(.*)$ \\1 if { src 10.0.0.0/8 } { req.hdr(x-forwarded-for) -m found }".to_string(),
            "add-header x-forwarded-for %[src] unless { src 127.0.0.0/8 } || { src 10.0.0.0/8 }".to_string(),
        ]
    );
}

#[test]
fn header_name_is_added_and_the_client_header_is_kept() {
    let (r, d) = rules(&config("", "        option forwardfor header X-Client\n", ""));
    assert_eq!(
        r,
        [
            "deny if { path_beg /x }",
            "replace-header x-forwarded-for ^(.*)$ \\1 if { req.hdr(x-forwarded-for) -m found }",
            "add-header x-client %[src]",
        ]
    );
    assert!(has_warning(&d, 4, "x-client"), "{d:#?}");
}

#[test]
fn if_none_adds_only_when_the_request_has_none_and_keeps_the_rest() {
    let (r, _) = rules(&config("", "        option forwardfor if-none\n", "        option forwardfor if-none\n"));
    assert_eq!(
        r,
        [
            "deny if { path_beg /x }",
            "replace-header x-forwarded-for ^(.*)$ \\1 if { req.hdr(x-forwarded-for) -m found }",
            "add-header x-forwarded-for %[src] unless { req.hdr(x-forwarded-for) -m found }",
        ]
    );
}

#[test]
fn if_none_counts_only_when_both_sides_ask_for_it() {
    // The backend without if-none wants the header added whatever the client sent.
    let (r, _) = rules(&config("", "        option forwardfor if-none\n", "        option forwardfor\n"));
    assert_eq!(r, ["deny if { path_beg /x }", "add-header x-forwarded-for %[src]"]);
}

#[test]
fn the_backend_names_the_header_when_it_has_an_option() {
    let (r, _) = rules(&config("", "        option forwardfor header X-Front\n", "        option forwardfor header X-Back\n"));
    assert_eq!(
        r,
        [
            "deny if { path_beg /x }",
            "replace-header x-forwarded-for ^(.*)$ \\1 if { req.hdr(x-forwarded-for) -m found }",
            "add-header x-back %[src]",
        ]
    );
}

#[test]
fn a_plain_frontend_option_with_a_backend_that_says_no_writes_no_rule() {
    let (r, _) = rules(&config("", "        option forwardfor\n", "        no option forwardfor\n"));
    assert_eq!(r, ["deny if { path_beg /x }"]);
}

#[test]
fn an_option_in_defaults_reaches_the_frontend() {
    let defaults = "defaults\n    mode http\n    option forwardfor except 127.0.0.0/8\n";
    let (r, _) = rules(&config(defaults, "", ""));
    assert_eq!(r.last().map(String::as_str), Some("add-header x-forwarded-for %[src] unless { src 127.0.0.0/8 }"), "{r:#?}");
    assert_eq!(r.iter().filter(|t| t.starts_with("replace-header")).count(), 1, "{r:#?}");
}

#[test]
fn without_the_option_no_rule_is_written() {
    let (r, d) = rules(&config("", "", ""));
    assert_eq!(r, ["deny if { path_beg /x }"]);
    assert!(d.iter().all(|x| x.severity != Severity::Error), "{d:#?}");
}

#[test]
fn a_bad_network_is_an_error_at_its_line() {
    let d = fail(&config("", "        option forwardfor except example.com\n", ""));
    assert!(has_error(&d, 4, "example.com"), "{d:#?}");
}

/// The header comes after the rules of the backend, and `allow` ends these only.
#[test]
fn an_allow_of_the_backend_does_not_leave_the_header_out() {
    let (got, d) = rules(&config("", "", "    http-request allow if { path /open }\n    http-request deny if { path /shut }\n    option forwardfor header X-Client\n"));
    assert_eq!(got[0], "set-var(txn.uniproxy.allowed) bool(true) if { path /open }");
    assert_eq!(got[1], "deny if { path /shut } !{ var(txn.uniproxy.allowed) -m bool }");
    assert!(got[2..].iter().any(|r| r == "add-header x-client %[src]"), "{got:#?}");
    assert!(!d.iter().any(|x| x.message.contains("allow")), "nothing is lost: {d:#?}");
}
