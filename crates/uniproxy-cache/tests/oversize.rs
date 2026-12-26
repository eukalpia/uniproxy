//! Objects over max-object-size are abandoned mid-store, and abandoned writers give
//! their bytes back at once.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

const TARGET: &str = "/big";

fn small_object_cache() -> uniproxy_cache::Cache {
    cache_with(CacheConfig {
        max_object_size: 1000,
        ..CacheConfig::new(1 << 20)
    })
}

/// Header bytes for `cache-control: max-age=60` (name 13 + value 10). The object limit
/// counts stored header bytes plus body bytes.
const HEAD_BYTES: usize = 13 + 10;

#[test]
fn object_growing_past_max_object_size_is_abandoned_mid_store() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    let mut w = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => resp.accept(t, NOW).expect("head accepted"),
        other => panic!("{}", kind(&other)),
    };
    assert!(w.body(&[1u8; 600]), "600 bytes still fit");
    assert!(!w.body(&[1u8; 500]), "1100 bytes do not fit in 1000");
    assert!(!w.body(&[1u8; 1]), "an abandoned writer stays abandoned");
    assert!(!w.finish(NOW), "an abandoned object is never stored");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
    let s = c.stats();
    assert_eq!(s.abandoned, 1);
    assert_eq!(s.stores, 0);
    assert_eq!(s.bytes, 0, "abandoned bytes are returned at once");
}

#[test]
fn object_of_exactly_max_object_size_is_stored() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    assert!(put(&c, &req, &resp, &vec![1u8; 1000 - HEAD_BYTES], NOW));
    expect_hit(req.lookup(&c, NOW));
}

#[test]
fn object_one_byte_over_max_object_size_is_abandoned() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    let mut w = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => resp.accept(t, NOW).expect("head accepted"),
        other => panic!("{}", kind(&other)),
    };
    assert!(!w.body(&vec![1u8; 1000 - HEAD_BYTES + 1]));
    assert!(!w.finish(NOW));
    assert_eq!(c.stats().abandoned, 1);
}

#[test]
fn declared_content_length_over_the_limit_is_refused_at_the_head() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("content-length", "5000");
    let ticket = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    assert!(resp.accept(ticket, NOW).is_none());
}

#[test]
fn in_flight_bytes_are_accounted_until_finish_or_abandon() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    let mut w = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => resp.accept(t, NOW).expect("accepted"),
        other => panic!("{}", kind(&other)),
    };
    assert!(w.body(&[9u8; 300]));
    let s = c.stats();
    assert!(s.reserved_bytes > 0, "an open writer holds budget");
    assert_eq!(s.reserved_bytes, s.bytes, "nothing is stored yet");
    assert!(w.finish(NOW));
    let s = c.stats();
    assert_eq!(s.reserved_bytes, 0);
    assert!(s.bytes > 0);
}

#[test]
fn dropped_writer_releases_its_bytes_and_key() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    {
        let mut w = match req.lookup(&c, NOW) {
            Lookup::Miss(t) => resp.accept(t, NOW).expect("accepted"),
            other => panic!("{}", kind(&other)),
        };
        assert!(w.body(&[1u8; 100]));
        // dropped here without finish
    }
    assert_eq!(c.stats().bytes, 0);
    assert_eq!(c.stats().abandoned, 1);
    assert!(put(&c, &req, &resp, b"second writer gets the key", NOW));
}

#[test]
fn zero_byte_chunked_response_with_oversize_headers_is_refused() {
    let c = small_object_cache();
    let req = Req::get("example.test", TARGET);
    let pad = "a".repeat(1200);
    let resp = Resp::ok()
        .h("cache-control", "max-age=60")
        .h("x-pad", &pad);
    let ticket = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    assert!(resp.accept(ticket, NOW).is_none(), "headers alone exceed max_object_size even without Content-Length");
}
