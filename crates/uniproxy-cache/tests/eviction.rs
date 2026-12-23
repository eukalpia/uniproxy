//! Byte budget and eviction order.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Lookup};

fn fresh() -> Resp {
    Resp::ok().h("cache-control", "max-age=600")
}

fn key(i: usize) -> Req {
    // Keys are all the same length, so every entry has the same accounted cost.
    let targets = [
        "/k/0", "/k/1", "/k/2", "/k/3", "/k/4", "/k/5", "/k/6", "/k/7", "/k/8", "/k/9",
    ];
    Req::get("example.test", targets[i])
}

fn budget_cache(total: usize) -> uniproxy_cache::Cache {
    cache_with(CacheConfig {
        max_object_size: total / 2,
        ..CacheConfig::new(total)
    })
}

/// Accounted cost of one 1000-byte entry, measured rather than assumed.
fn unit_cost() -> usize {
    let probe = budget_cache(1 << 20);
    assert!(put(&probe, &key(0), &fresh(), &[1u8; 1000], NOW));
    probe.stats().bytes
}

#[test]
fn accounted_bytes_never_exceed_the_budget_and_the_oldest_entry_goes_first() {
    let cost = unit_cost();
    let c = budget_cache(cost * 3 + cost / 2);
    for i in 0..4 {
        assert!(put(&c, &key(i), &fresh(), &[1u8; 1000], NOW));
        assert!(c.stats().bytes <= cost * 3 + cost / 2);
    }
    let s = c.stats();
    assert_eq!(s.entries, 3);
    assert_eq!(s.evictions, 1);
    assert!(
        matches!(key(0).lookup(&c, NOW), Lookup::Miss(_)),
        "oldest entry must be evicted"
    );
    expect_hit(key(3).lookup(&c, NOW));
}

#[test]
fn exactly_floor_budget_over_cost_entries_fit() {
    let cost = unit_cost();
    let total = cost * 5 + 10;
    let c = budget_cache(total);
    for i in 0..10 {
        put(&c, &key(i), &fresh(), &[1u8; 1000], NOW);
    }
    assert_eq!(c.stats().entries, 5);
    assert!(c.stats().bytes <= total);
    assert_eq!(c.stats().evictions, 5);
}

#[test]
fn a_hit_refreshes_recency_so_another_entry_is_evicted() {
    let cost = unit_cost();
    let c = budget_cache(cost * 3);
    for i in 0..3 {
        assert!(put(&c, &key(i), &fresh(), &[1u8; 1000], NOW));
    }
    expect_hit(key(0).lookup(&c, NOW));
    assert!(put(&c, &key(3), &fresh(), &[1u8; 1000], NOW));
    assert!(
        matches!(key(1).lookup(&c, NOW), Lookup::Miss(_)),
        "least recently used is key 1"
    );
    expect_hit(key(0).lookup(&c, NOW));
    expect_hit(key(2).lookup(&c, NOW));
    expect_hit(key(3).lookup(&c, NOW));
}

#[test]
fn stats_bytes_track_stored_entries_exactly() {
    let cost = unit_cost();
    let c = budget_cache(cost * 4);
    put(&c, &key(0), &fresh(), &[1u8; 1000], NOW);
    put(&c, &key(1), &fresh(), &[1u8; 1000], NOW);
    assert_eq!(c.stats().bytes, cost * 2);
    assert_eq!(c.stats().reserved_bytes, 0);
}
