//! `http-err-codes` and `http-fail-codes` of the global section become `http_err_codes` and
//! `http_fail_codes`, applied in the order of the lines.

use crate::common::*;

const BACKEND: &str = "defaults\n\x20   mode http\nfrontend web\n\x20   bind :8080\n\x20   default_backend app\nbackend app\n\x20   server s1 10.0.0.1:8080\n";

#[test]
fn the_lines_come_across_in_order() {
    let (cfg, _) = ok(&format!("global\n\x20   http-err-codes 400-499 -450\n\x20   http-err-codes +500\n\x20   http-fail-codes +403\n{BACKEND}"));
    assert!(!cfg.http_codes.err.contains(450));
    assert!(cfg.http_codes.err.contains(500) && cfg.http_codes.err.contains(499));
    assert!(cfg.http_codes.fail.contains(403) && cfg.http_codes.fail.contains(500));
}

#[test]
fn without_the_lines_the_defaults_are_haproxys() {
    let (cfg, _) = ok(&format!("global\n{BACKEND}"));
    assert_eq!(cfg.http_codes, uniproxy_config::model::HttpCodes::default());
}

#[test]
fn a_range_that_is_no_range_is_an_error_at_its_line() {
    let d = fail("global\n\x20   http-err-codes 400-499 600\n");
    assert!(has_error(&d, 2, "600"));
}

#[test]
fn a_line_without_codes_is_an_error() {
    let d = fail("global\n\x20   http-fail-codes\n");
    assert!(has_error(&d, 2, "http-fail-codes"));
}
