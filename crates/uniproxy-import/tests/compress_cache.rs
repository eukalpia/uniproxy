//! `compression` → `compress`, `cache` → `cache`, `cache-use` / `cache-store` → кеш сайта.

use crate::common;

use common::*;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}
use uniproxy_config::model::{ByteSize, CompressAlgo};
use uniproxy_import::Severity;

fn fe(extra: &str) -> String {
    format!(
        "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        {extra}\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn compression_algo_maps_in_order_and_identity_is_ignored() {
    let (cfg, _) = ok(&fe("    compression algo identity gzip deflate br\n"));
    let c = site(&cfg, "a.example.com")
        .compress
        .clone()
        .expect("compress");
    assert_eq!(
        c.algorithms,
        [
            CompressAlgo::Gzip,
            CompressAlgo::Deflate,
            CompressAlgo::Brotli
        ]
    );
    assert!(c.types.is_empty());
}

#[test]
fn compression_type_becomes_types() {
    let (cfg, _) = ok(&fe(
        "    compression algo gzip\n    compression type text/html application/json\n",
    ));
    let c = site(&cfg, "a.example.com").compress.clone().unwrap();
    assert_eq!(c.types, ["text/html", "application/json"]);
}

#[test]
fn raw_deflate_is_error_with_line() {
    let d = fail(&fe("    compression algo raw-deflate\n"));
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 4),
        "{d:#?}"
    );
}

#[test]
fn compression_offload_is_warning() {
    let (_, d) = ok(&fe("    compression offload\n    compression algo gzip\n"));
    assert!(
        d.iter().any(|x| x.severity == Severity::Warning
            && x.line == 4
            && x.message.contains("сжимает")),
        "{d:#?}"
    );
}

#[test]
fn compression_in_defaults_reaches_sites() {
    let src = "defaults\n\
        \x20   mode http\n\
        \x20   compression algo gzip\n\
frontend web\n\
        \x20   bind :8080\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        site(&cfg, "a.example.com")
            .compress
            .clone()
            .unwrap()
            .algorithms,
        [CompressAlgo::Gzip]
    );
}

#[test]
fn backend_compression_applies_to_site_and_conflicting_backends_are_error() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   acl g hdr(host) -i b.example.com\n\
        \x20   use_backend app if h\n\
        \x20   use_backend other if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   compression algo gzip\n\
        \x20   server s1 10.0.0.1:8080\n\
backend other\n\
        \x20   mode http\n\
        \x20   compression algo br\n\
        \x20   server s2 10.0.0.2:8080\n";
    let d = fail(src);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 14),
        "{d:#?}"
    );
}

const CACHE: &str = "cache static\n\
        \x20   total-max-size 256\n\
        \x20   max-object-size 4194304\n\
        \x20   max-age 600\n\
        \x20   process-vary on\n";

fn with_cache(extra_front: &str, extra_back: &str) -> String {
    format!(
        "{CACHE}frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        {extra_front}\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        {extra_back}\
        \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn cache_section_maps_to_site_cache_and_rules_are_dropped() {
    let (cfg, d) = ok(&with_cache(
        "",
        "    http-request cache-use static\n    http-response cache-store static\n",
    ));
    let c = site(&cfg, "a.example.com").cache.clone().expect("cache");
    assert_eq!(c.size, ByteSize(256 << 20));
    assert_eq!(c.max_object, ByteSize(4 << 20));
    assert_eq!(c.max_age.as_secs(), 600);
    assert!(c.vary);
    assert!(texts(&site(&cfg, "a.example.com").http_request).is_empty());
    assert!(texts(&site(&cfg, "a.example.com").http_response).is_empty());
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Warning && x.message.contains("GET")),
        "{d:#?}"
    );
}

#[test]
fn process_vary_off_and_missing_limits_use_haproxy_defaults() {
    let src = "cache plain\n\
        \x20   total-max-size 16\n\
        frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   acl h hdr(host) -i a.example.com\n\
        \x20   http-request cache-use plain\n\
        \x20   use_backend app if h\n\
backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let c = site(&cfg, "a.example.com").cache.clone().unwrap();
    assert_eq!(c.size, ByteSize(16 << 20));
    assert!(!c.vary);
    assert_eq!(c.max_age.as_secs(), 60);
}

#[test]
fn cache_use_of_unknown_section_is_error_with_line() {
    let src = with_cache("    http-request cache-use nope\n", "");
    let d = fail(&src);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.message.contains("nope")),
        "{d:#?}"
    );
}

#[test]
fn cache_use_with_condition_is_error() {
    let src = with_cache("", "    http-request cache-use static if { path_beg /x }\n");
    let d = fail(&src);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.line == 13),
        "{d:#?}"
    );
}
