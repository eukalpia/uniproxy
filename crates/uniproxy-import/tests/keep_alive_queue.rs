//! `max-keep-alive-queue` of a backend: `max_keep_alive_queue` of its route.

use crate::common::*;

fn app(backend: &str) -> String {
    format!(
        "frontend web\n\x20   bind :8080\n\x20   mode http\n\x20   acl h hdr(host) -i a.example.com\n\x20   use_backend app if h\nbackend app\n\x20   mode http\n{backend}    server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn the_limit_comes_across_and_minus_one_is_no_limit() {
    let (cfg, _) = ok(&app("    max-keep-alive-queue 5\n"));
    assert_eq!(only_proxy(&cfg, "a.example.com").max_keep_alive_queue, Some(5));
    let (cfg, _) = ok(&app("    max-keep-alive-queue -1\n"));
    assert_eq!(only_proxy(&cfg, "a.example.com").max_keep_alive_queue, None);
    let (cfg, _) = ok(&app(""));
    assert_eq!(only_proxy(&cfg, "a.example.com").max_keep_alive_queue, None);
}

#[test]
fn a_value_below_minus_one_is_an_error_at_its_line() {
    let d = fail(&app("    max-keep-alive-queue -2\n"));
    assert!(has_error(&d, 8, "-1 или число от 0"), "{d:?}");
}
