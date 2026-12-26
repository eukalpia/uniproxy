//! Vary with the three supported request headers (accept-encoding, referer, origin),
//! accept-encoding normalization, and the secondary-entry limit.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

const TARGET: &str = "/vary";

fn vary_cache(max_secondary: usize) -> uniproxy_cache::Cache {
    cache_with(CacheConfig {
        process_vary: true,
        max_secondary_entries: max_secondary,
        ..CacheConfig::new(1 << 20)
    })
}

fn gzip_resp() -> Resp {
    Resp::ok()
        .h("cache-control", "max-age=60")
        .h("vary", "Accept-Encoding")
}

#[test]
fn accept_encoding_order_is_normalized() {
    let c = vary_cache(10);
    let stored = Req::get("example.test", TARGET).h("accept-encoding", "gzip, br");
    assert!(put(&c, &stored, &gzip_resp(), b"gz", NOW));
    let reordered = Req::get("example.test", TARGET).h("accept-encoding", "br,gzip");
    assert_eq!(body(&expect_hit(reordered.lookup(&c, NOW))), b"gz");
}

#[test]
fn different_accept_encoding_is_a_different_variant() {
    let c = vary_cache(10);
    let stored = Req::get("example.test", TARGET).h("accept-encoding", "gzip, br");
    assert!(put(&c, &stored, &gzip_resp(), b"gz", NOW));
    let other = Req::get("example.test", TARGET).h("accept-encoding", "br");
    assert!(matches!(other.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn accept_encoding_case_and_surrounding_spaces_are_normalized() {
    let c = vary_cache(10);
    let stored = Req::get("example.test", TARGET).h("accept-encoding", "GZIP ,  Br");
    assert!(put(&c, &stored, &gzip_resp(), b"gz", NOW));
    let plain = Req::get("example.test", TARGET).h("accept-encoding", "gzip,br");
    expect_hit(plain.lookup(&c, NOW));
}

#[test]
fn quality_values_are_part_of_the_variant_but_q_1_equals_the_default() {
    let c = vary_cache(10);
    let stored = Req::get("example.test", TARGET).h("accept-encoding", "gzip;q=1.0");
    assert!(put(&c, &stored, &gzip_resp(), b"gz", NOW));
    expect_hit(
        Req::get("example.test", TARGET)
            .h("accept-encoding", "gzip")
            .lookup(&c, NOW),
    );

    let weighted = Req::get("example.test", TARGET).h("accept-encoding", "gzip;q=0.5, br");
    assert!(put(&c, &weighted, &gzip_resp(), b"w", NOW));
    // Same codings, different weights, so the server may choose differently: keep apart.
    let reordered_weighted =
        Req::get("example.test", TARGET).h("accept-encoding", "br, gzip;q=0.5");
    assert_eq!(body(&expect_hit(reordered_weighted.lookup(&c, NOW))), b"w");
    // Without weights the codings are a different variant from the weighted ones.
    let unweighted = Req::get("example.test", TARGET).h("accept-encoding", "gzip, br");
    assert!(matches!(unweighted.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn multiple_accept_encoding_lines_are_one_list() {
    let c = vary_cache(10);
    let split = Req::get("example.test", TARGET)
        .h("accept-encoding", "gzip")
        .h("accept-encoding", "br");
    assert!(put(&c, &split, &gzip_resp(), b"gz", NOW));
    let joined = Req::get("example.test", TARGET).h("accept-encoding", "br, gzip");
    expect_hit(joined.lookup(&c, NOW));
}

#[test]
fn absent_accept_encoding_is_a_distinct_variant_from_gzip() {
    let c = vary_cache(10);
    let gz = Req::get("example.test", TARGET).h("accept-encoding", "gzip");
    assert!(put(&c, &gz, &gzip_resp(), b"gz", NOW));
    assert!(matches!(
        Req::get("example.test", TARGET).lookup(&c, NOW),
        Lookup::Miss(_)
    ));
}

#[test]
fn referer_is_part_of_the_key_when_varied() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("vary", "Referer");
    let a = Req::get("example.test", TARGET).h("referer", "https://a.test/page");
    assert!(put(&c, &a, &resp, b"from-a", NOW));
    let same = Req::get("example.test", TARGET).h("referer", "https://a.test/page");
    assert_eq!(body(&expect_hit(same.lookup(&c, NOW))), b"from-a");
    let other = Req::get("example.test", TARGET).h("referer", "https://b.test/page");
    assert!(matches!(other.lookup(&c, NOW), Lookup::Miss(_)));
    let none = Req::get("example.test", TARGET);
    assert!(matches!(none.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn origin_absent_and_present_are_different_variants() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("vary", "Origin");
    let with_origin = Req::get("example.test", TARGET).h("origin", "https://app.test");
    assert!(put(&c, &with_origin, &resp, b"cors", NOW));
    assert!(matches!(
        Req::get("example.test", TARGET).lookup(&c, NOW),
        Lookup::Miss(_)
    ));
    expect_hit(with_origin.lookup(&c, NOW));
}

#[test]
fn several_supported_vary_names_all_take_part() {
    let c = vary_cache(10);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("vary", "Accept-Encoding, Referer");
    let req = Req::get("example.test", TARGET)
        .h("accept-encoding", "gzip")
        .h("referer", "https://a.test/");
    assert!(put(&c, &req, &resp, b"v", NOW));
    expect_hit(req.lookup(&c, NOW));
    let other_ref = Req::get("example.test", TARGET)
        .h("accept-encoding", "gzip")
        .h("referer", "https://b.test/");
    assert!(matches!(other_ref.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn multiple_referer_lines_are_malformed_and_bypass_the_cache() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("vary", "Referer");
    let single = Req::get("example.test", TARGET).h("referer", "https://a.test/");
    assert!(put(&c, &single, &resp, b"a", NOW));
    let doubled = Req::get("example.test", TARGET)
        .h("referer", "https://a.test/")
        .h("referer", "https://a.test/");
    assert!(matches!(doubled.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn multiple_origin_lines_are_malformed_and_bypass_the_cache() {
    let c = vary_cache(10);
    let doubled = Req::get("example.test", TARGET)
        .h("origin", "https://a.test")
        .h("origin", "https://b.test");
    assert!(matches!(doubled.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn non_varying_response_is_shared_across_accept_encoding() {
    let c = vary_cache(10);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    assert!(put(
        &c,
        &Req::get("example.test", TARGET).h("accept-encoding", "gzip"),
        &resp,
        b"same",
        NOW
    ));
    let br = Req::get("example.test", TARGET).h("accept-encoding", "br");
    assert_eq!(body(&expect_hit(br.lookup(&c, NOW))), b"same");
}

#[test]
fn secondary_entries_are_limited_per_primary_key() {
    let c = vary_cache(2);
    let resp = gzip_resp();
    assert!(put(
        &c,
        &Req::get("example.test", TARGET).h("accept-encoding", "gzip"),
        &resp,
        b"1",
        NOW
    ));
    assert!(put(
        &c,
        &Req::get("example.test", TARGET).h("accept-encoding", "br"),
        &resp,
        b"2",
        NOW
    ));
    // Who asks for variants that nobody else needs must not keep out those that are in use.
    let gzip = Req::get("example.test", TARGET).h("accept-encoding", "gzip");
    assert_eq!(body(&expect_hit(gzip.lookup(&c, NOW))), b"1");
    let third = Req::get("example.test", TARGET).h("accept-encoding", "zstd");
    assert!(put(&c, &third, &resp, b"3", NOW));
    assert_eq!(c.stats().entries, 2);
    assert_eq!(body(&expect_hit(gzip.lookup(&c, NOW))), b"1");
    let br = Req::get("example.test", TARGET).h("accept-encoding", "br");
    assert!(matches!(br.lookup(&c, NOW), Lookup::Miss(_)));
    // The limit is per primary key: another URI is unaffected.
    assert!(put(
        &c,
        &Req::get("example.test", "/other").h("accept-encoding", "zstd"),
        &resp,
        b"ok",
        NOW
    ));
}

#[test]
fn replacing_an_existing_variant_does_not_count_against_the_limit() {
    let c = vary_cache(1);
    let resp = gzip_resp();
    let req = Req::get("example.test", TARGET).h("accept-encoding", "gzip");
    assert!(put(&c, &req, &resp, b"first", NOW));
    // A no-cache request skips the lookup, so its response refreshes the stored variant.
    let refresh = req.clone().h("cache-control", "no-cache");
    assert!(put(&c, &refresh, &resp, b"second", NOW + 1));
    assert_eq!(body(&expect_hit(req.lookup(&c, NOW + 1))), b"second");
    assert_eq!(c.stats().entries, 1);
}

/// A resource that begins to vary: what was stored of it before is for nobody now.
#[test]
fn an_answer_that_varies_takes_the_place_of_one_that_did_not() {
    let c = vary_cache(10);
    let of = |origin: &str| Req::get("example.test", TARGET).h("origin", origin);
    let before = of("https://a.test");
    let ticket = expect_miss(before.clone().h("cache-control", "no-cache").lookup(&c, NOW));
    assert!(put(&c, &before, &Resp::ok().h("cache-control", "max-age=60"), b"for all", NOW));
    assert!(store(ticket, &Resp::ok().h("cache-control", "max-age=60").h("vary", "origin"), b"for a", NOW));
    assert_eq!(body(&expect_hit(before.lookup(&c, NOW))), b"for a");
    assert!(matches!(of("https://b.test").lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn expired_secondary_entries_do_not_evict_fresh_variants() {
    let c = vary_cache(2);
    let fresh = Resp::ok().h("cache-control", "max-age=60").h("vary", "accept-encoding");
    let short = Resp::ok().h("cache-control", "max-age=5").h("vary", "accept-encoding");
    let br = Req::get("example.test", TARGET).h("accept-encoding", "br");
    let gzip = Req::get("example.test", TARGET).h("accept-encoding", "gzip");
    let zstd = Req::get("example.test", TARGET).h("accept-encoding", "zstd");
    // Store long-lived `br` first (older LRU), then short-lived `gzip` (newer LRU).
    assert!(put(&c, &br, &fresh, b"br", NOW));
    assert!(put(&c, &gzip, &short, b"gzip", NOW + 1));
    // After `gzip` expires, storing `zstd` must prune expired `gzip` instead of evicting fresh `br`.
    assert!(put(&c, &zstd, &fresh, b"zstd", NOW + 10));
    assert_eq!(body(&expect_hit(br.lookup(&c, NOW + 10))), b"br");
    assert_eq!(body(&expect_hit(zstd.lookup(&c, NOW + 10))), b"zstd");
}
