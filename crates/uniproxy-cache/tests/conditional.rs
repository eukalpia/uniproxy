//! Conditional requests answered from the cache: If-None-Match and If-Modified-Since.

use crate::common;

use common::*;
use uniproxy_cache::Lookup;

const TARGET: &str = "/cond";

fn stored_with_etag(c: &uniproxy_cache::Cache, etag: &str) {
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("etag", etag)
        .h("date", date(NOW));
    assert!(put(
        c,
        &Req::get("example.test", TARGET),
        &resp,
        b"0123456789",
        NOW
    ));
}

#[test]
fn matching_if_none_match_gets_a_304_without_a_body() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let req = Req::get("example.test", TARGET).h("if-none-match", "\"v1\"");
    let r = expect_304(req.lookup(&c, NOW + 1));
    assert_eq!(r.status, 304);
    assert!(r.body.is_none());
    assert_eq!(age_of(&r), 1);
    assert_eq!(header(&r, "etag"), Some(&b"\"v1\""[..]));
}

#[test]
fn non_matching_if_none_match_gets_the_full_response() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let req = Req::get("example.test", TARGET).h("if-none-match", "\"v2\"");
    let r = expect_hit(req.lookup(&c, NOW));
    assert_eq!(body(&r), b"0123456789");
}

#[test]
fn if_none_match_uses_weak_comparison() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "W/\"v1\"");
    let req = Req::get("example.test", TARGET).h("if-none-match", "\"v1\"");
    expect_304(req.lookup(&c, NOW));
}

#[test]
fn if_none_match_list_matches_any_member_and_respects_quoted_commas() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"b,c\"");
    let list = Req::get("example.test", TARGET).h("if-none-match", "\"a\", \"b,c\", \"d\"");
    expect_304(list.lookup(&c, NOW));
    let miss = Req::get("example.test", TARGET).h("if-none-match", "\"a\", \"b\"");
    expect_hit(miss.lookup(&c, NOW));
}

#[test]
fn if_none_match_star_matches_any_stored_entity() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let req = Req::get("example.test", TARGET).h("if-none-match", "*");
    expect_304(req.lookup(&c, NOW));
}

#[test]
fn if_modified_since_at_or_after_last_modified_gets_a_304() {
    let c = cache(1 << 20);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("last-modified", date(NOW - 500));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    let same = Req::get("example.test", TARGET).h("if-modified-since", date(NOW - 500));
    expect_304(same.lookup(&c, NOW));
    let later = Req::get("example.test", TARGET).h("if-modified-since", date(NOW));
    expect_304(later.lookup(&c, NOW));
}

#[test]
fn if_modified_since_before_last_modified_gets_the_full_response() {
    let c = cache(1 << 20);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("last-modified", date(NOW - 500));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    let older = Req::get("example.test", TARGET).h("if-modified-since", date(NOW - 600));
    expect_hit(older.lookup(&c, NOW));
}

#[test]
fn if_none_match_takes_precedence_over_if_modified_since() {
    let c = cache(1 << 20);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("etag", "\"v1\"")
        .h("last-modified", date(NOW - 500));
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    // The date alone would match, but the ETag does not, so RFC 9110 says send 200.
    let req = Req::get("example.test", TARGET)
        .h("if-none-match", "\"other\"")
        .h("if-modified-since", date(NOW));
    expect_hit(req.lookup(&c, NOW));
}

#[test]
fn conditional_request_without_stored_validator_gets_the_full_response() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let other = Req::get("example.test", "/no-etag-here");
    assert!(put(
        &c,
        &other,
        &Resp::ok().h("cache-control", "max-age=60"),
        b"x",
        NOW
    ));
    let req = Req::get("example.test", "/no-etag-here").h("if-none-match", "\"v1\"");
    expect_hit(req.lookup(&c, NOW));
}

#[test]
fn stale_entry_is_never_answered_with_304() {
    let c = cache(1 << 20);
    let resp = Resp::ok()
        .h("cache-control", "max-age=10")
        .h("etag", "\"v1\"");
    assert!(put(&c, &Req::get("example.test", TARGET), &resp, b"x", NOW));
    let req = Req::get("example.test", TARGET).h("if-none-match", "\"v1\"");
    assert!(matches!(req.lookup(&c, NOW + 10), Lookup::Miss(_)));
}

#[test]
fn head_with_matching_if_none_match_gets_a_304() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let req = Req::get("example.test", TARGET)
        .method("HEAD")
        .h("if-none-match", "\"v1\"");
    expect_304(req.lookup(&c, NOW));
}

#[test]
fn not_modified_keeps_validators_and_drops_the_body_headers() {
    let c = cache(1 << 20);
    stored_with_etag(&c, "\"v1\"");
    let req = Req::get("example.test", TARGET).h("if-none-match", "\"v1\"");
    let r = expect_304(req.lookup(&c, NOW));
    assert!(header(&r, "content-length").is_none());
    assert_eq!(header(&r, "etag"), Some(&b"\"v1\""[..]));
    assert!(header(&r, "date").is_some());
}
