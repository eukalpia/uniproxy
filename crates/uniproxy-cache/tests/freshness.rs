//! Freshness lifetime: s-maxage > max-age > Expires - Date, capped by max-age, with the
//! validator heuristic. Also covers when an entry stops being served.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

const TARGET: &str = "/f";

fn served_at(c: &uniproxy_cache::Cache, now: u64) -> bool {
    matches!(
        Req::get("example.test", TARGET).lookup(c, now),
        Lookup::Hit(_)
    )
}

#[test]
fn s_maxage_wins_over_max_age() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("cache-control", "max-age=10, s-maxage=20");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 19));
    assert!(!served_at(&c, NOW + 20));
}

#[test]
fn max_age_wins_over_expires() {
    let c = cache(1 << 20);
    let resp = Resp::ok()
        .h("cache-control", "max-age=10")
        .h("date", date(NOW))
        .h("expires", date(NOW + 100));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 9));
    assert!(!served_at(&c, NOW + 10));
}

#[test]
fn expires_minus_date_is_the_lifetime() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("date", date(NOW)).h("expires", date(NOW + 25));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 24));
    assert!(!served_at(&c, NOW + 25));
}

#[test]
fn expires_is_measured_from_the_origin_date_not_from_receipt() {
    // Origin stamped the response 100 s ago and says it expires 10 s from its own Date.
    // Lifetime is therefore 110 s, and the 100 s already spent leave 10 s here. The
    // configured max-age cap is raised so it does not hide that arithmetic.
    let c = cache_with(CacheConfig {
        max_age: 3600,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok()
        .h("date", date(NOW - 100))
        .h("expires", date(NOW + 10));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 9));
    assert!(!served_at(&c, NOW + 10));
}

#[test]
fn expires_in_the_past_is_not_stored() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("date", date(NOW)).h("expires", date(NOW - 1));
    assert!(!put(
        &c,
        &Req::get("example.test", TARGET),
        &resp,
        b"x",
        NOW
    ));
}

#[test]
fn invalid_expires_is_treated_as_already_expired() {
    // RFC 9111 section 5.3: "0" and other invalid dates mean "in the past".
    let c = cache(1 << 20);
    let resp = Resp::ok().h("expires", "0");
    assert!(!put(
        &c,
        &Req::get("example.test", TARGET),
        &resp,
        b"x",
        NOW
    ));
}

#[test]
fn max_age_is_capped_by_configured_max_age() {
    let c = cache(1 << 20); // default max_age is 60
    let resp = Resp::ok().h("cache-control", "max-age=3600");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 59));
    assert!(!served_at(&c, NOW + 60));
}

#[test]
fn s_maxage_is_capped_by_configured_max_age_too() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("cache-control", "s-maxage=3600");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(!served_at(&c, NOW + 60));
}

#[test]
fn configured_max_age_applies_to_expires_too() {
    let c = cache_with(CacheConfig {
        max_age: 5,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok()
        .h("date", date(NOW))
        .h("expires", date(NOW + 500));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 4));
    assert!(!served_at(&c, NOW + 5));
}

#[test]
fn zero_configured_max_age_stores_nothing() {
    let c = cache_with(CacheConfig {
        max_age: 0,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok().h("cache-control", "max-age=30");
    assert!(!put(
        &c,
        &Req::get("example.test", TARGET),
        &resp,
        b"x",
        NOW
    ));
}

#[test]
fn freshness_boundary_is_exclusive() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(served_at(&c, NOW + 59));
    assert!(!served_at(&c, NOW + 60));
}

#[test]
fn stale_entry_is_removed_on_lookup_and_its_bytes_are_freed() {
    let c = cache(1 << 20);
    let resp = Resp::ok().h("cache-control", "max-age=5");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    assert!(c.stats().bytes > 0);
    assert!(!served_at(&c, NOW + 5));
    assert_eq!(c.stats().bytes, 0);
    assert_eq!(c.stats().entries, 0);
}

#[test]
fn entry_that_turns_stale_while_its_body_streams_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=5");
    assert!(!put_split(&c, &req, &resp, b"x", NOW, NOW + 5));
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
}
