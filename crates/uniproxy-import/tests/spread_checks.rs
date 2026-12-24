//! `spread-checks` and `max-spread-checks` of the global section: `limits.spread_checks` and
//! `limits.max_spread_checks`.

use std::time::Duration;

use crate::common::*;

const BACKEND: &str = "defaults\n\x20   mode http\nfrontend web\n\x20   bind :8080\n\x20   default_backend app\nbackend app\n\x20   server s1 10.0.0.1:8080\n";

#[test]
fn both_keep_their_values_in_limits() {
    let (cfg, _) = ok(&format!("global\n\x20   spread-checks 20\n\x20   max-spread-checks 2s\n{BACKEND}"));
    assert_eq!(cfg.limits.spread_checks, 20);
    assert_eq!(cfg.limits.max_spread_checks, Some(Duration::from_secs(2)));
}

#[test]
fn a_percentage_above_fifty_is_an_error_at_its_line() {
    let d = fail("global\n\x20   spread-checks 51\n");
    assert!(has_error(&d, 2, "0..50"));
}

#[test]
fn without_the_directives_the_defaults_are_haproxys() {
    let (cfg, _) = ok(&format!("global\n{BACKEND}"));
    assert_eq!(cfg.limits.spread_checks, 0);
    assert_eq!(cfg.limits.max_spread_checks, None);
}
