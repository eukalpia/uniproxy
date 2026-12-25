//! `capture cookie <name> len <n>` of HAProxy: a cookie capture in both directions.

use crate::common;
use common::*;

#[test]
fn capture_cookie_is_a_cookie_capture_in_both_directions() {
    let src = "frontend web\n\x20 bind :8080\n\x20 mode http\n\x20 capture cookie sid len 8\n\x20 default_backend app\nbackend app\n\x20 mode http\n\x20 server s1 127.0.0.1:9\n";
    let (cfg, _) = ok(src);
    let site = site(&cfg, "*");
    assert_eq!(site.captures.request[0].cookie.as_deref(), Some("sid"));
    assert_eq!(site.captures.response[0].cookie.as_deref(), Some("sid"));
    assert_eq!(site.captures.request[0].len, 8);
}

#[test]
fn a_cookie_name_with_a_separator_is_refused() {
    let src = "frontend web\n\x20 bind :8080\n\x20 mode http\n\x20 capture cookie a=b len 8\n\x20 default_backend app\nbackend app\n\x20 mode http\n\x20 server s1 127.0.0.1:9\n";
    let d = fail(src);
    assert!(!d.is_empty(), "a cookie name with = is an error");
}
