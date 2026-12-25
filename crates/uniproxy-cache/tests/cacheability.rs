//! Every rule that decides whether a request may be looked up or stored, and whether a
//! response may be stored. Each rule has a test that fails if the rule is dropped.

use crate::common;

use common::*;
use uniproxy_cache::{Cache, CacheConfig, Lookup};

const TARGET: &str = "/static/app.css";

fn fresh() -> Resp {
    Resp::ok().h("cache-control", "max-age=30")
}

// --- response side: status and headers -----------------------------------------------

#[test]
fn stores_plain_200_get_and_serves_it() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(put(&c, &req, &fresh(), b"body{}", NOW));
    let r = expect_hit(req.lookup(&c, NOW + 1));
    assert_eq!(body(&r), b"body{}");
}

#[test]
fn only_status_200_is_stored() {
    for status in [
        201u16, 203, 204, 206, 301, 302, 304, 307, 400, 404, 410, 500, 503,
    ] {
        let c = cache(1 << 20);
        let req = Req::get("example.test", TARGET);
        let resp = Resp::status(status).h("cache-control", "max-age=30");
        assert!(
            !put(&c, &req, &resp, b"x", NOW),
            "status {status} must not be stored"
        );
        assert!(
            matches!(req.lookup(&c, NOW), Lookup::Miss(_)),
            "status {status} left an entry"
        );
    }
}

#[test]
fn set_cookie_prevents_storage() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = fresh().h("set-cookie", "sid=1");
    assert!(!put(&c, &req, &resp, b"x", NOW));
}

#[test]
fn no_store_response_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "no-store, max-age=30"),
        b"x",
        NOW
    ));
}

#[test]
fn private_response_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "private, max-age=30"),
        b"x",
        NOW
    ));
    let req2 = Req::get("example.test", "/other");
    assert!(!put(
        &c,
        &req2,
        &Resp::ok().h("cache-control", r#"private="set-cookie", max-age=30"#),
        b"x",
        NOW
    ));
}

#[test]
fn no_cache_response_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "no-cache, max-age=30"),
        b"x",
        NOW
    ));
}

#[test]
fn pragma_no_cache_response_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(&c, &req, &fresh().h("pragma", "no-cache"), b"x", NOW));
}

#[test]
fn max_age_zero_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "max-age=0"),
        b"x",
        NOW
    ));
}

#[test]
fn s_maxage_zero_overrides_max_age_and_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "max-age=30, s-maxage=0"),
        b"x",
        NOW
    ));
}

#[test]
fn invalid_max_age_number_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "max-age=abc"),
        b"x",
        NOW
    ));
}

#[test]
fn response_without_freshness_or_validator_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &Resp::ok().h("content-type", "text/css"),
        b"x",
        NOW
    ));
}

#[test]
fn validator_alone_is_stored_with_the_max_age_heuristic() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(put(&c, &req, &Resp::ok().h("etag", "\"v1\""), b"x", NOW));
    assert!(matches!(req.lookup(&c, NOW + 59), Lookup::Hit(_)));
    assert!(matches!(req.lookup(&c, NOW + 60), Lookup::Miss(_)));
}

#[test]
fn last_modified_alone_counts_as_a_validator() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("last-modified", date(NOW - 1000));
    assert!(put(&c, &req, &resp, b"x", NOW));
}

#[test]
fn unsupported_vary_header_is_not_stored() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let req = Req::get("example.test", TARGET);
    assert!(!put(&c, &req, &fresh().h("vary", "user-agent"), b"x", NOW));
}

#[test]
fn vary_star_is_never_stored() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let req = Req::get("example.test", TARGET);
    assert!(!put(&c, &req, &fresh().h("vary", "*"), b"x", NOW));
}

#[test]
fn vary_is_refused_when_process_vary_is_disabled() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &fresh().h("vary", "accept-encoding"),
        b"x",
        NOW
    ));
}

#[test]
fn supported_vary_is_stored_when_process_vary_is_enabled() {
    let c = cache_with(CacheConfig {
        process_vary: true,
        ..CacheConfig::new(1 << 20)
    });
    let req = Req::get("example.test", TARGET).h("accept-encoding", "gzip");
    assert!(put(
        &c,
        &req,
        &fresh().h("vary", "Accept-Encoding"),
        b"x",
        NOW
    ));
}

#[test]
fn content_length_above_max_object_size_is_not_stored() {
    let c = cache_with(CacheConfig {
        max_object_size: 100,
        ..CacheConfig::new(1 << 20)
    });
    let req = Req::get("example.test", TARGET);
    assert!(!put(
        &c,
        &req,
        &fresh().h("content-length", "200"),
        &[0u8; 200],
        NOW
    ));
}

#[test]
fn response_already_stale_on_arrival_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = Resp::ok().h("cache-control", "max-age=30").h("age", "30");
    assert!(!put(&c, &req, &resp, b"x", NOW));
}

#[test]
fn invalid_date_header_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    assert!(!put(&c, &req, &fresh().h("date", "yesterday"), b"x", NOW));
}

#[test]
fn content_length_mismatch_at_finish_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = fresh().h("content-length", "10");
    assert!(
        !put(&c, &req, &resp, b"four", NOW),
        "a truncated body must not be cached"
    );
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
}

// --- request side: methods, versions, bodies -----------------------------------------

#[test]
fn unsafe_methods_bypass_lookup_and_store() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let req = Req::get("example.test", TARGET).method(m);
        assert!(
            matches!(req.lookup(&c, NOW), Lookup::Bypass),
            "{m} must bypass"
        );
    }
}

#[test]
fn head_is_never_stored_when_it_misses() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", "/nothing-yet").method("HEAD");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn head_is_served_from_a_get_entry_without_a_body() {
    let c = cache(1 << 20);
    put(
        &c,
        &Req::get("example.test", TARGET),
        &fresh(),
        b"abcd",
        NOW,
    );
    let head = Req::get("example.test", TARGET).method("HEAD");
    let r = expect_hit(head.lookup(&c, NOW));
    assert!(r.body.is_none());
    assert_eq!(header(&r, "content-length"), Some(&b"4"[..]));
}

#[test]
fn http10_requests_bypass_the_cache() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let req = Req::get("example.test", TARGET).http10();
    assert!(matches!(req.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn requests_with_a_body_bypass_the_cache() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let with_body = Req::get("example.test", TARGET).with_body();
    assert!(matches!(with_body.lookup(&c, NOW), Lookup::Bypass));
    let chunked = Req::get("example.test", TARGET).h("transfer-encoding", "chunked");
    assert!(matches!(chunked.lookup(&c, NOW), Lookup::Bypass));
    let cl = Req::get("example.test", TARGET).h("content-length", "5");
    assert!(matches!(cl.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn zero_content_length_request_is_still_cacheable() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let req = Req::get("example.test", TARGET).h("content-length", "0");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Hit(_)));
}

#[test]
fn invalidate_removes_entries_after_an_unsafe_success() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let post = Req::get("example.test", TARGET).method("POST");
    assert_eq!(post.invalidate(&c), 1);
    assert!(matches!(
        Req::get("example.test", TARGET).lookup(&c, NOW),
        Lookup::Miss(_)
    ));
}

/// A change is for all the threads, for all the scopes, and for what the server said before it.
#[test]
fn a_change_is_seen_by_the_caches_of_all_threads() {
    let forgotten = std::sync::Arc::new(uniproxy_cache::Forgotten::new());
    let of_thread = || Cache::sharing(CacheConfig::new(1 << 20), forgotten.clone()).unwrap();
    let (a, b) = (of_thread(), of_thread());
    let get = |scope| Req::get("example.test", TARGET).scope(scope);
    let other = Req::get("example.test", "/other");
    put(&a, &get("1"), &fresh(), b"old", NOW);
    put(&a, &other, &fresh(), b"other", NOW);
    assert!(matches!(get("2").lookup(&a, NOW), Lookup::Miss(_)), "another scope, another answer");
    let on_its_way = expect_miss(get("2").lookup(&a, NOW));
    let half = fresh().accept(expect_miss(get("3").lookup(&a, NOW)), NOW).unwrap();
    assert_eq!(Req::get("example.test", TARGET).method("POST").invalidate(&b), 0);
    assert!(matches!(get("1").lookup(&a, NOW), Lookup::Miss(_)));
    assert!(!store(on_its_way, &fresh(), b"old", NOW) && !half.finish(NOW));
    assert_eq!(body(&expect_hit(other.lookup(&a, NOW))), b"other");
    assert!(put(&a, &get("1"), &fresh(), b"new", NOW));
    assert_eq!(body(&expect_hit(get("1").lookup(&a, NOW))), b"new");
}

/// Whether the client still knows the right representation is for the server to say.
#[test]
fn a_precondition_of_a_change_goes_to_the_server() {
    let c = cache(1 << 20);
    let get = Req::get("example.test", TARGET);
    put(&c, &get, &fresh(), b"x", NOW);
    for name in ["if-match", "if-unmodified-since"] {
        assert!(matches!(get.clone().h(name, "\"e\"").lookup(&c, NOW), Lookup::Miss(_)), "{name}");
    }
}

// --- request side: Authorization, no-store, no-cache, Pragma, max-age ---------------

#[test]
fn authorization_request_does_not_read_an_anonymous_entry() {
    let c = cache(1 << 20);
    put(
        &c,
        &Req::get("example.test", TARGET),
        &fresh(),
        b"public",
        NOW,
    );
    let authed = Req::get("example.test", TARGET).h("authorization", "Bearer t");
    assert!(matches!(authed.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn authorization_response_without_public_or_s_maxage_is_not_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", "/private").h("authorization", "Basic x");
    assert!(!put(&c, &req, &fresh(), b"secret", NOW));
    assert!(matches!(
        Req::get("example.test", "/private").lookup(&c, NOW),
        Lookup::Miss(_)
    ));
}

#[test]
fn authorization_response_with_public_is_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET).h("authorization", "Basic x");
    assert!(put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "public, max-age=30"),
        b"x",
        NOW
    ));
    assert!(matches!(
        Req::get("example.test", TARGET).lookup(&c, NOW),
        Lookup::Hit(_)
    ));
}

#[test]
fn authorization_response_with_s_maxage_is_stored() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET).h("authorization", "Basic x");
    assert!(put(
        &c,
        &req,
        &Resp::ok().h("cache-control", "s-maxage=30"),
        b"x",
        NOW
    ));
}

#[test]
fn request_no_store_reads_but_never_writes() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"old", NOW);
    let no_store = Req::get("example.test", TARGET).h("cache-control", "no-store");
    assert_eq!(body(&expect_hit(no_store.lookup(&c, NOW))), b"old");
    let fresh_path = Req::get("example.test", "/new").h("cache-control", "no-store");
    assert!(matches!(fresh_path.lookup(&c, NOW), Lookup::Bypass));
}

#[test]
fn request_no_cache_skips_lookup_but_refreshes_the_entry() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"old", NOW);
    let no_cache = Req::get("example.test", TARGET).h("cache-control", "no-cache");
    let ticket = match no_cache.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("no-cache must not read the entry, got {}", kind(&other)),
    };
    let mut w = fresh().accept(ticket, NOW).expect("store allowed");
    assert!(w.body(b"new"));
    assert!(w.finish(NOW));
    assert_eq!(
        body(&expect_hit(
            Req::get("example.test", TARGET).lookup(&c, NOW)
        )),
        b"new"
    );
}

#[test]
fn pragma_no_cache_without_cache_control_skips_lookup() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let req = Req::get("example.test", TARGET).h("pragma", "no-cache");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
}

#[test]
fn pragma_is_ignored_when_cache_control_is_present() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    // only-if-cached is not a lookup bypass here, so a Hit proves Pragma was ignored.
    let req = Req::get("example.test", TARGET)
        .h("pragma", "no-cache")
        .h("cache-control", "only-if-cached");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Hit(_)));
}

#[test]
fn request_max_age_skips_lookup() {
    let c = cache(1 << 20);
    put(&c, &Req::get("example.test", TARGET), &fresh(), b"x", NOW);
    let req = Req::get("example.test", TARGET).h("cache-control", "max-age=0");
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
}

// --- what is stored -------------------------------------------------------------------

#[test]
fn stored_headers_drop_hop_by_hop_fields_and_origin_age() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let resp = fresh()
        .h("connection", "x-hop")
        .h("x-hop", "1")
        .h("keep-alive", "timeout=5")
        .h("content-type", "text/css");
    assert!(put(&c, &req, &resp, b"body{}", NOW));
    let r = expect_hit(req.lookup(&c, NOW));
    assert!(header(&r, "connection").is_none());
    assert!(header(&r, "x-hop").is_none());
    assert!(header(&r, "keep-alive").is_none());
    assert_eq!(header(&r, "content-type"), Some(&b"text/css"[..]));
    assert_eq!(header(&r, "content-length"), Some(&b"6"[..]));
}

#[test]
fn abandoned_or_failed_store_leaves_no_entry() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let ticket = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    let w = fresh().accept(ticket, NOW).expect("accepted");
    drop(w);
    assert!(matches!(req.lookup(&c, NOW), Lookup::Miss(_)));
    assert_eq!(c.stats().bytes, 0);
}
