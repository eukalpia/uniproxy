//! `http-request set-header` / `del-header` stay in `http_request` where a later reader can see the
//! header: an ACL by name, a route condition, a log format, a whole-header reader, a cache.
//! Lifted to the route's `headers` they would run after all of them.

use crate::common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}

fn lifted(cfg: &uniproxy_config::model::Config, host: &str, name: &str) -> bool {
    site(cfg, host)
        .routes
        .iter()
        .any(|r| r.headers.set.iter().any(|(n, _)| n == name) || r.headers.remove.iter().any(|n| n == name))
}

const ACL_BY_NAME: &str = "frontend web\n\
    \x20   bind :8080\n\
    \x20   mode http\n\
    \x20   http-request del-header X-Admin\n\
    \x20   acl is_admin req.hdr(X-Admin) -m found\n\
    \x20   http-request allow if is_admin\n\
    \x20   use_backend admin if is_admin\n\
    \x20   default_backend app\n\
backend admin\n\
    \x20   mode http\n\
    \x20   server s1 10.0.0.2:8080\n\
backend app\n\
    \x20   mode http\n\
    \x20   server s1 10.0.0.1:8080\n";

#[test]
fn a_header_read_by_a_named_acl_is_not_lifted() {
    let (cfg, _) = ok(ACL_BY_NAME);
    assert!(!lifted(&cfg, "*", "x-admin"));
    assert_eq!(texts(&site(&cfg, "*").http_request), ["del-header X-Admin", "allow if is_admin"]);
}

#[test]
fn a_header_read_by_a_route_condition_is_not_lifted() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Role user\n\
        \x20   use_backend admin if { req.hdr(X-Role) -m str admin }\n\
        \x20   default_backend app\n\
    backend admin\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.2:8080\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-role"));
    assert_eq!(texts(&site(&cfg, "*").http_request), ["set-header X-Role user"]);
}

#[test]
fn a_header_read_by_the_backend_rules_is_not_lifted() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Tenant 7\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   acl tenant req.hdr(X-Tenant) -m found\n\
        \x20   http-request deny if tenant\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-tenant"));
}

#[test]
fn a_header_read_by_a_log_format_is_not_lifted() {
    let src = "global\n\
        \x20   log 127.0.0.1 local0\n\
    defaults\n\
        \x20   mode http\n\
    frontend web\n\
        \x20   bind :8080\n\
        \x20   http-request del-header X-Trace\n\
        \x20   log-format \"%[req.hdr(X-Trace)]\"\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-trace"));
}

#[test]
fn a_whole_header_reader_keeps_every_header_in_place() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Free 1\n\
        \x20   http-request deny if { req.hdr_cnt(X-Other) gt 1 }\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-free"));
}

#[test]
fn a_cache_keeps_every_header_in_place() {
    let src = "cache shared\n\
        \x20   total-max-size 4\n\
        \x20   max-age 60\n\
    frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header Accept-Language en\n\
        \x20   http-request cache-use shared\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "accept-language"));
}

#[test]
fn a_header_nobody_else_names_is_still_lifted() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Plain yes\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(lifted(&cfg, "*", "x-plain"));
}

#[test]
fn an_authorization_check_keeps_authorization_in_place() {
    let src = "userlist u\n\
        \x20   user a insecure-password b\n\
    frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request del-header Authorization\n\
        \x20   http-request auth realm x if !{ http_auth(u) }\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "authorization"));
}

#[test]
fn a_deny_after_cache_use_is_a_warning_not_an_error() {
    let src = "cache shared\n\
        \x20   total-max-size 4\n\
        \x20   max-age 60\n\
    frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request cache-use shared\n\
        \x20   http-request deny if { path_beg /admin }\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, d) = ok(src);
    assert!(has_warning(&d, 8, "cache-use"), "{d:#?}");
    // The rule stays where it is: the cache is in front of it only for the warning.
    assert_eq!(texts(&site(&cfg, "*").http_request), ["deny if { path_beg /admin }"]);
}

#[test]
fn a_rule_before_cache_use_is_kept_in_front_of_it() {
    let src = "cache shared\n\
        \x20   total-max-size 4\n\
        \x20   max-age 60\n\
    frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request deny if { path_beg /admin }\n\
        \x20   http-request cache-use shared\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(texts(&site(&cfg, "*").http_request), ["deny if { path_beg /admin }"]);
}

#[test]
fn a_pattern_delete_after_a_set_keeps_the_set_in_place() {
    // A pattern `del-header` removes every header it matches, not only the one it names: a set before
    // it must stay before it, so both stay rules of http_request.
    for delete in ["del-header X-B -m beg", "del-header X-.* -m reg", "del-header X-Z -m sub", "del-header X-Q -m end"] {
        let src = format!(
            "frontend web\n\
            \x20   bind :8080\n\
            \x20   mode http\n\
            \x20   http-request set-header X-A 1\n\
            \x20   http-request {delete}\n\
            \x20   default_backend app\n\
        backend app\n\
            \x20   mode http\n\
            \x20   server s1 10.0.0.1:8080\n"
        );
        let (cfg, _) = ok(&src);
        assert!(!lifted(&cfg, "*", "x-a"), "{delete}");
        assert_eq!(texts(&site(&cfg, "*").http_request), ["set-header X-A 1".to_string(), delete.to_string()]);
    }
}

#[test]
fn a_cookie_header_read_by_cook_fetch_is_not_lifted() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request del-header Cookie\n\
        \x20   acl has_sess req.cook(SESS) -m found\n\
        \x20   use_backend authed if has_sess\n\
        \x20   default_backend app\n\
    backend authed\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.2:8080\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "cookie"));
    assert_eq!(texts(&site(&cfg, "*").http_request), ["del-header Cookie"]);
}

#[test]
fn an_allow_rule_keeps_surrounding_header_rules_in_place() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header X-Role guest\n\
        \x20   http-request allow if { path /public }\n\
        \x20   http-request set-header X-Role member\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-role"));
    assert_eq!(
        texts(&site(&cfg, "*").http_request),
        ["set-header X-Role guest", "allow if { path /public }", "set-header X-Role member"]
    );
}

#[test]
fn a_bin_headers_writer_keeps_header_rules_in_place() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request del-header X-Admin\n\
        \x20   http-request add-headers-bin var(txn.h)\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "x-admin"));
    assert_eq!(
        texts(&site(&cfg, "*").http_request),
        ["del-header X-Admin", "add-headers-bin var(txn.h)"]
    );
}

#[test]
fn framing_header_is_not_lifted_into_native_headers() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request set-header Connection keep-alive\n\
        \x20   default_backend app\n\
    backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert!(!lifted(&cfg, "*", "connection"));
    assert_eq!(texts(&site(&cfg, "*").http_request), ["set-header Connection keep-alive"]);
}
