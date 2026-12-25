//! `cache-use` answers a hit where it stands. The request rules after it are said about, one warning
//! each where a hit would meet them differently; nothing is refused.

use crate::common::*;
use uniproxy_import::Diagnostic;

/// The warnings about the rules: the conversion's own note on `cache-use` is not one of them.
fn about_rules(d: &[Diagnostic]) -> Vec<&Diagnostic> {
    d.iter().filter(|x| !x.message.contains("кеширует все")).collect()
}

const CACHE: &str = "cache shared\n\
    \x20   total-max-size 4\n\
    \x20   max-age 60\n";

fn front(rules: &str) -> String {
    front_with(CACHE, rules)
}

fn front_with(cache: &str, rules: &str) -> String {
    format!(
        "{cache}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request cache-use shared\n\
        {rules}\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn a_deny_after_cache_use_is_stricter_and_only_warned() {
    let (_, d) = ok(&front("        \x20   http-request deny if { path_beg /admin }\n"));
    assert!(has_warning(&d, 8, "строже"), "{d:#?}");
}

#[test]
fn an_address_change_after_cache_use_is_warned_because_the_key_moves() {
    let (_, d) = ok(&front("        \x20   http-request set-path /other\n"));
    assert!(has_warning(&d, 8, "ключ кеша"), "{d:#?}");
}

#[test]
fn a_header_change_needs_no_word_unless_the_cache_reads_headers() {
    let (_, d) = ok(&front("        \x20   http-request set-header X-A 1\n"));
    assert!(about_rules(&d).is_empty(), "{d:#?}");
}

#[test]
fn a_header_change_is_warned_when_process_vary_is_on() {
    let cache = "cache shared\n\
        \x20   total-max-size 4\n\
        \x20   max-age 60\n\
        \x20   process-vary on\n";
    let src = front_with(cache, "        \x20   http-request set-header X-A 1\n");
    let (_, d) = ok(&src);
    // The cache section has one line more, so the rule is on line 9.
    assert!(has_warning(&d, 9, "заголовки"), "{d:#?}");
}

#[test]
fn a_rule_before_cache_use_is_not_said_about() {
    let src = format!(
        "{CACHE}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request deny if {{ path_beg /admin }}\n\
        \x20   http-request cache-use shared\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    );
    let (_, d) = ok(&src);
    assert!(about_rules(&d).is_empty(), "{d:#?}");
}

#[test]
fn a_backend_deny_is_said_about_as_well() {
    let src = format!(
        "{CACHE}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request cache-use shared\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request deny if {{ path_beg /admin }}\n\
        \x20   server s1 10.0.0.1:8080\n"
    );
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 11, "строже"), "{d:#?}");
}

#[test]
fn a_deny_after_a_backend_cache_use_is_said_about_and_one_before_it_is_not() {
    let src = format!(
        "{CACHE}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   default_backend app\n\
backend app\n\
        \x20   mode http\n\
        \x20   http-request deny if {{ path_beg /a }}\n\
        \x20   http-request cache-use shared\n\
        \x20   http-request deny if {{ path_beg /b }}\n\
        \x20   server s1 10.0.0.1:8080\n"
    );
    let (_, d) = ok(&src);
    // Lines: the cache section is 3, the deny before cache-use is on 10, the one after it on 12.
    assert!(!has_warning(&d, 10, "строже"), "{d:#?}");
    assert!(has_warning(&d, 12, "строже"), "{d:#?}");
}

#[test]
fn a_counter_after_cache_use_is_warned_because_hits_are_counted_here() {
    let rules = "        stick-table type ip size 1m store http_req_rate(10s)\n\
        \x20   http-request track-sc0 src\n";
    let (_, d) = ok(&front(rules));
    // The table line is 8, the counter 9.
    assert!(has_warning(&d, 9, "счётчики"), "{d:#?}");
}
