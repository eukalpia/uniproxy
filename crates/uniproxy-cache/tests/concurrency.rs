//! Concurrent misses for one key: one writer stores, the others pass through.
//! "Concurrent" here means interleaved on one thread, which is how a thread-per-core
//! worker sees it.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

const TARGET: &str = "/race";

fn resp() -> Resp {
    Resp::ok().h("cache-control", "max-age=60")
}

#[test]
fn second_concurrent_miss_passes_through_while_the_first_writes() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let t1 = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    let t2 = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    let mut w1 = resp().accept(t1, NOW).expect("first writer");
    assert!(
        resp().accept(t2, NOW).is_none(),
        "second writer must pass through"
    );
    assert!(w1.body(b"from-first"));
    assert!(w1.finish(NOW));
    assert_eq!(body(&expect_hit(req.lookup(&c, NOW))), b"from-first");
    assert_eq!(c.stats().stores, 1);
}

#[test]
fn an_in_flight_response_is_invisible_until_it_finishes() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let t = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    let mut w = resp().accept(t, NOW).expect("writer");
    assert!(w.body(b"partial"));
    assert!(
        matches!(req.lookup(&c, NOW), Lookup::Miss(_)),
        "partial entry must not be served"
    );
    assert!(w.finish(NOW));
    expect_hit(req.lookup(&c, NOW));
}

#[test]
fn a_dropped_writer_frees_the_key_for_the_next_one() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let t1 = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    let w1 = resp().accept(t1, NOW).expect("first writer");
    drop(w1);
    let t2 = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    assert!(resp().accept(t2, NOW).is_some(), "key is free again");
}

#[test]
fn an_unused_ticket_holds_nothing() {
    let c = cache(1 << 20);
    let req = Req::get("example.test", TARGET);
    let ticket = match req.lookup(&c, NOW) {
        Lookup::Miss(t) => t,
        other => panic!("{}", kind(&other)),
    };
    drop(ticket);
    assert_eq!(c.stats().reserved_bytes, 0);
    assert!(put(&c, &req, &resp(), b"x", NOW));
}

#[test]
fn writers_share_the_budget_and_never_exceed_it() {
    let total = 3000;
    let c = cache_with(CacheConfig {
        max_object_size: 1500,
        ..CacheConfig::new(total)
    });
    let a = Req::get("example.test", "/a");
    let b = Req::get("example.test", "/b");
    let mut wa = match a.lookup(&c, NOW) {
        Lookup::Miss(t) => resp().accept(t, NOW).expect("a accepted"),
        other => panic!("{}", kind(&other)),
    };
    assert!(wa.body(&[1u8; 1200]));
    let mut wb = match b.lookup(&c, NOW) {
        Lookup::Miss(t) => resp().accept(t, NOW).expect("b accepted"),
        other => panic!("{}", kind(&other)),
    };
    // Feed b until the budget refuses. Whatever happens, the total must hold.
    let mut refused = false;
    for _ in 0..100 {
        if !wb.body(&[2u8; 100]) {
            refused = true;
            break;
        }
        assert!(c.stats().bytes <= total);
    }
    assert!(
        refused,
        "writer b must be stopped by the shared budget or object limit"
    );
    assert!(c.stats().bytes <= total);
    assert!(wa.finish(NOW));
    assert!(c.stats().bytes <= total);
}
