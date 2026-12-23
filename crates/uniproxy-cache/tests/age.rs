//! The Age header: residence time plus the origin's Age, recomputed on every hit.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

const TARGET: &str = "/age";

#[test]
fn age_grows_with_residence_time() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "max-age=100"),
        b"x",
        NOW
    ));
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW))), 0);
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW + 7))), 7);
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW + 30))), 30);
}

#[test]
fn origin_age_is_added_to_residence_time() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=100").h("age", "40");
    assert!(put(&c, &req, &resp, b"x", NOW));
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW))), 40);
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW + 5))), 45);
}

#[test]
fn served_age_header_replaces_the_origin_value() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=100").h("age", "40");
    assert!(put(&c, &req, &resp, b"x", NOW));
    let r = expect_hit(req.lookup(&c, NOW + 2));
    assert_eq!(header_count(&r, "age"), 1);
    assert_eq!(age_of(&r), 42);
}

#[test]
fn origin_age_counts_against_the_lifetime() {
    // max-age=60 with Age: 50 leaves 10 s of freshness here.
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60").h("age", "50");
    assert!(put(&c, &req, &resp, b"x", NOW));
    assert!(matches!(req.lookup(&c, NOW + 9), Lookup::Hit(_)));
    assert!(matches!(req.lookup(&c, NOW + 10), Lookup::Miss(_)));
}

#[test]
fn origin_age_at_or_above_the_lifetime_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60").h("age", "60");
    assert!(!put(&c, &req, &resp, b"x", NOW));
}

#[test]
fn invalid_origin_age_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60").h("age", "soon");
    assert!(!put(&c, &req, &resp, b"x", NOW));
}

#[test]
fn origin_date_skew_is_part_of_the_apparent_age() {
    // Date says the response was made 20 s before we received it, so 20 s are already gone.
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("date", date(NOW - 20));
    assert!(put(&c, &req, &resp, b"x", NOW));
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW))), 20);
}

#[test]
fn missing_date_falls_back_to_receipt_time() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "max-age=60"),
        b"x",
        NOW
    ));
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW + 3))), 3);
}

#[test]
fn age_is_capped_at_two_pow_31() {
    // HAProxy caps stored and served ages at CACHE_ENTRY_MAX_AGE = 2^31.
    let c = cache_with(CacheConfig {
        max_age: 1 << 40,
        ..CacheConfig::new(1 << 20)
    });
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok()
        .h("cache-control", "max-age=1099511627776")
        .h("age", "3000000000");
    assert!(put(&c, &req, &resp, b"x", NOW));
    assert_eq!(age_of(&expect_hit(req.lookup(&c, NOW))), 1 << 31);
}
