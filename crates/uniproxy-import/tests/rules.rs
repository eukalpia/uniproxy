//! ACL и правила `http-request` / `http-response`: переход в `acls`, `http_request`, `http_response`.

use crate::common;

use common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}
use uniproxy_config::model::{Action, PathMatch};

const FRONT_ACL: &str = "frontend web\n\
    \x20   bind :8080\n\
    \x20   mode http\n\
    \x20   acl admin path_beg /admin\n\
    \x20   acl h hdr(host) -i a.example.com\n\
    \x20   http-request deny if admin\n\
    \x20   http-response set-header Strict-Transport-Security max-age=31536000\n\
    \x20   use_backend app if h\n\
backend app\n\
    \x20   mode http\n\
    \x20   server s1 10.0.0.1:8080\n";

#[test]
fn frontend_rules_land_on_the_site_in_order_with_their_acl() {
    let (cfg, _) = ok(FRONT_ACL);
    let s = site(&cfg, "a.example.com");
    assert_eq!(texts(&s.http_request), ["deny if admin"]);
    assert_eq!(
        texts(&s.http_response),
        ["set-header Strict-Transport-Security max-age=31536000"]
    );
    let admin = s
        .acls
        .iter()
        .find(|a| a.name == "admin")
        .expect("acl copied");
    assert_eq!(admin.body.text, "path_beg /admin");
    assert!(s.routes.iter().all(|r| r.http_request.is_empty()));
}

#[test]
fn acl_used_only_by_native_condition_is_not_copied() {
    let (cfg, _) = ok(FRONT_ACL);
    let s = site(&cfg, "a.example.com");
    assert!(s.acls.iter().all(|a| a.name != "h"), "{:?}", s.acls);
}

#[test]
fn backend_rules_land_on_the_routes_of_that_backend() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request deny if { path_beg /internal }\n\
        \x20   http-response set-header X-Served-By app\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert!(s.http_request.is_empty());
    let r = &s.routes[0];
    assert_eq!(texts(&r.http_request), ["deny if { path_beg /internal }"]);
    assert_eq!(texts(&r.http_response), ["set-header X-Served-By app"]);
}

#[test]
fn backend_rule_referencing_frontend_acl_copies_the_definition_to_the_site() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl admin path_beg /admin\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request deny if admin\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert_eq!(texts(&s.routes[0].http_request), ["deny if admin"]);
    assert!(
        s.acls
            .iter()
            .any(|a| a.name == "admin" && a.body.text == "path_beg /admin")
    );
}

#[test]
fn rule_order_is_preserved_for_site_and_route_lists() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl x path_beg /x\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   http-request set-header X-One 1 if x\n\
        \x20   http-request deny if x\n\
        \x20   http-request return status 204 if h\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request del-header X-Three if x\n\
        \x20   http-request set-header X-Four 4 if x\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert_eq!(
        texts(&s.http_request),
        [
            "set-header X-One 1 if x",
            "deny if x",
            "return status 204 if h"
        ]
    );
    assert_eq!(
        texts(&s.routes[0].http_request),
        ["del-header X-Three if x", "set-header X-Four 4 if x"]
    );
}

#[test]
fn native_mappings_are_not_emitted_twice() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Env prod\n\
        \x20   http-request redirect location https://a.example.com/new code 301 if { hdr(host) -i a.example.com }\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "a.example.com");
    assert!(s.http_request.is_empty(), "{:?}", texts(&s.http_request));
    assert!(
        s.routes
            .iter()
            .any(|r| matches!(r.action, Action::Redirect(_)))
    );
    assert!(
        s.routes
            .iter()
            .all(|r| r.headers.set.iter().any(|(n, _)| n == "x-env")
                || matches!(r.action, Action::Redirect(_)))
    );
}

#[test]
fn redirect_scheme_is_verbatim_rule() {
    let src = "frontend plain\n\
        \x20   bind :80\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   http-request redirect scheme https code 301 if !{ ssl_fc }\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        texts(&site(&cfg, "a.example.com").http_request),
        ["redirect scheme https code 301 if !{ ssl_fc }"]
    );
}

#[test]
fn rule_unknown_to_uniproxy_is_error_with_line() {
    let src = FRONT_ACL.replace(
        "http-request deny if admin",
        "http-request frobnicate if admin",
    );
    let d = fail(&src);
    assert!(
        has_error(&d, 6, "frobnicate") || has_error(&d, 6, ""),
        "{d:#?}"
    );
    assert!(d.iter().any(|x| x.line == 6), "{d:#?}");
}

#[test]
fn rule_referencing_missing_acl_is_error_with_line() {
    let src = FRONT_ACL.replace("http-request deny if admin", "http-request deny if nope");
    let d = fail(&src);
    assert!(
        d.iter()
            .any(|x| x.line == 6 && x.severity == uniproxy_import::Severity::Error),
        "{d:#?}"
    );
}

#[test]
fn acl_unknown_to_uniproxy_is_error_at_acl_line_when_used() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl r nosuchfetch x\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   http-request deny if r\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(
        d.iter()
            .any(|x| x.line == 4 && x.severity == uniproxy_import::Severity::Error),
        "{d:#?}"
    );
}

#[test]
fn unused_unsupported_acl_is_not_an_error() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl r path_reg ^/x\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    ok(src);
}

#[test]
fn acl_lines_with_one_name_are_alternatives() {
    let src = FRONT_ACL.replace("path_beg /admin\n", "path_beg /admin\n    acl admin path /root\n");
    let (cfg, _) = ok(&src);
    let s = site(&cfg, "a.example.com");
    let bodies: Vec<&str> = s.acls.iter().filter(|a| a.name == "admin").map(|a| a.body.text.as_str()).collect();
    assert_eq!(bodies, ["path_beg /admin", "path /root"]);
}

#[test]
fn same_acl_name_with_different_bodies_on_one_site_is_error() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   acl x path_beg /a\n\
        \x20   http-request deny if x\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   acl x path_beg /b\n\
        \x20   http-request deny if x\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(
        d.iter()
            .any(|x| x.severity == uniproxy_import::Severity::Error && x.line == 10),
        "{d:#?}"
    );
}

#[test]
fn route_rule_paths_are_plain_prefix_routes() {
    // Sanity: the matcher of the route is unaffected by the rule lists.
    let (cfg, _) = ok(FRONT_ACL);
    let r = &site(&cfg, "a.example.com").routes[0];
    assert_eq!(r.matcher.path, PathMatch::Prefix(String::new()));
}

#[test]
fn rule_after_header_op_on_same_header_keeps_the_order() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-A 1\n\
        \x20   http-request deny if { hdr(x-a) -m found }\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        texts(&site(&cfg, "a.example.com").http_request),
        ["set-header X-A 1", "deny if { hdr(x-a) -m found }"]
    );
}

#[test]
fn backend_rule_touching_frontend_header_keeps_the_order() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Mode fe\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request del-header X-Mode if { path_beg /x }\n\
        \x20   server s1 10.0.0.1:8080\n";
    // The frontend's set-header is read by the backend's rule, so it stays in front of it.
    let (cfg, _) = ok(src);
    assert_eq!(texts(&site(&cfg, "a.example.com").http_request), ["set-header X-Mode fe"]);
    let route = &site(&cfg, "a.example.com").routes[0];
    assert_eq!(texts(&route.http_request), ["del-header X-Mode if { path_beg /x }"]);
    assert!(route.headers.remove.is_empty() && route.headers.set.is_empty());
}
