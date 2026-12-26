//! Cache poisoning and key construction.
//!
//! The proxy strips or overwrites X-Forwarded-Host, X-Forwarded-Proto and similar headers
//! before forwarding, and the cache keys on the routed host. These tests show that a
//! client cannot pick another entry by changing headers the key does not use.

use crate::common;

use common::*;
use uniproxy_cache::Lookup;

const TARGET: &str = "/home?lang=en";

fn resp() -> Resp {
    Resp::ok().h("cache-control", "max-age=60")
}

#[test]
fn key_uses_the_routed_host_not_the_client_host_header() {
    let c = cache(1 << 20);
    let victim = Req::get("a.test", TARGET).h("host", "a.test");
    assert!(put(&c, &victim, &resp(), b"legit page", NOW));

    // The attacker sends a different Host, and the proxy routed it to a.test anyway.
    let attacker = Req::get("a.test", TARGET).h("host", "evil.test");
    assert_eq!(body(&expect_hit(attacker.lookup(&c, NOW))), b"legit page");
}

#[test]
fn x_forwarded_host_does_not_select_another_entry() {
    let c = cache(1 << 20);
    let routed = Req::get("a.test", TARGET);
    assert!(put(&c, &routed, &resp(), b"for a.test", NOW));

    let spoofed = Req::get("a.test", TARGET).h("x-forwarded-host", "evil.test");
    assert_eq!(body(&expect_hit(spoofed.lookup(&c, NOW))), b"for a.test");
}

#[test]
fn a_different_routed_host_never_reads_the_entry() {
    let c = cache(1 << 20);
    assert!(put(
        &c,
        &Req::get("a.test", TARGET),
        &resp(),
        b"for a.test",
        NOW
    ));
    let other = Req::get("b.test", TARGET).h("host", "a.test");
    assert!(matches!(other.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn host_is_compared_case_insensitively() {
    let c = cache(1 << 20);
    assert!(put(&c, &Req::get("a.test", TARGET), &resp(), b"x", NOW));
    expect_hit(Req::get("A.TEST", TARGET).lookup(&c, NOW));
}

#[test]
fn scheme_is_part_of_the_key() {
    let c = cache(1 << 20);
    assert!(put(&c, &Req::get("a.test", TARGET), &resp(), b"http", NOW));
    let https = Req::get("a.test", TARGET).scheme("https");
    assert!(matches!(https.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn query_string_is_part_of_the_key() {
    let c = cache(1 << 20);
    assert!(put(&c, &Req::get("a.test", "/x?a=1"), &resp(), b"one", NOW));
    assert!(matches!(
        Req::get("a.test", "/x?a=2").lookup(&c, NOW),
        Lookup::Miss(_)
    ));
    assert!(matches!(
        Req::get("a.test", "/x").lookup(&c, NOW),
        Lookup::Miss(_)
    ));
    assert_eq!(
        body(&expect_hit(Req::get("a.test", "/x?a=1").lookup(&c, NOW))),
        b"one"
    );
}

#[test]
fn head_and_get_share_the_key_but_post_never_reads_it() {
    let c = cache(1 << 20);
    assert!(put(
        &c,
        &Req::get("a.test", TARGET),
        &resp(),
        b"get body",
        NOW
    ));
    expect_hit(Req::get("a.test", TARGET).method("HEAD").lookup(&c, NOW));
    assert!(matches!(
        Req::get("a.test", TARGET).method("POST").lookup(&c, NOW),
        Lookup::Bypass
    ));
}

#[test]
fn an_authorized_request_never_reads_a_shared_entry() {
    let c = cache(1 << 20);
    assert!(put(
        &c,
        &Req::get("a.test", TARGET),
        &resp(),
        b"public page",
        NOW
    ));
    let authed = Req::get("a.test", TARGET).h("authorization", "Bearer secret");
    assert!(matches!(authed.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn a_request_for_one_host_cannot_store_into_another_hosts_key() {
    let c = cache(1 << 20);
    assert!(put(&c, &Req::get("a.test", TARGET), &resp(), b"a", NOW));
    // Same path, different routed host: stores its own entry and leaves a.test's intact.
    assert!(put(&c, &Req::get("b.test", TARGET), &resp(), b"b", NOW));
    assert_eq!(
        body(&expect_hit(Req::get("a.test", TARGET).lookup(&c, NOW))),
        b"a"
    );
    assert_eq!(
        body(&expect_hit(Req::get("b.test", TARGET).lookup(&c, NOW))),
        b"b"
    );
}

#[test]
fn connection_naming_a_cache_directive_refuses_caching() {
    let c = cache(1 << 20);
    for nominated in ["cache-control", "pragma", "expires", "age", "date", "vary", "set-cookie"] {
        let req = Req::get("a.test", TARGET);
        let resp = Resp::ok()
            .h("cache-control", "max-age=60")
            .h("etag", "\"e1\"")
            .h("connection", nominated);
        let ticket = expect_miss(req.lookup(&c, NOW));
        assert!(resp.accept(ticket, NOW).is_none(), "connection: {nominated} must prevent caching");
    }
}
