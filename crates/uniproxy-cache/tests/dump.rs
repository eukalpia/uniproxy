//! `show cache` reads a cache: the fresh entries, most recently used first, and no more than asked.

use crate::common;

use common::*;
use uniproxy_cache::{CacheConfig, Dump};

fn fresh(seconds: u32) -> Resp {
    Resp::ok().h("cache-control", format!("max-age={seconds}"))
}

/// A cache whose freshness is not capped below the lifetimes the tests give.
fn cache(total: usize) -> uniproxy_cache::Cache {
    cache_with(CacheConfig { max_age: 3600, ..CacheConfig::new(total) })
}

fn req(i: usize) -> Req {
    let targets = ["/d/0", "/d/1", "/d/2", "/d/3"];
    Req::get("example.test", targets[i])
}

#[test]
fn fresh_entries_come_most_recently_used_first_and_stale_ones_are_left_out() {
    let c = cache(1 << 20);
    assert!(put(&c, &req(0), &fresh(600), &[1u8; 100], NOW));
    assert!(put(&c, &req(1), &fresh(60), &[2u8; 2000], NOW));
    assert!(put(&c, &req(2), &fresh(600), &[3u8; 10], NOW));
    // Using entry 0 makes it the most recent.
    assert!(matches!(req(0).lookup(&c, NOW), uniproxy_cache::Lookup::Hit(_)));

    // At NOW + 120 the 60-second entry is stale.
    let d: Dump = c.dump(NOW + 120, &mut 10);
    let sizes: Vec<usize> = d.entries.iter().map(|e| e.size).collect();
    assert_eq!(sizes, [100, 10], "most recently used first, the stale one left out");
    assert!(d.entries.iter().all(|e| e.expire > 0 && e.expire <= 600));
    assert_eq!(d.entries[0].blocks, 1, "a 100-byte entry takes one 1 KiB block");
    assert!(!d.truncated);
}

#[test]
fn a_dump_walks_no_more_than_it_is_asked_for() {
    let c = cache(1 << 20);
    for i in 0..4 {
        assert!(put(&c, &req(i), &fresh(600), &[1u8; 10], NOW));
    }
    let mut left = 6;
    assert!(!c.dump(NOW, &mut left).truncated);
    let d = c.dump(NOW, &mut left);
    assert_eq!((d.entries.len(), left), (2, 0), "another cache has used up four");
    assert!(d.truncated);
}

#[test]
fn free_blocks_are_what_the_budget_has_left() {
    let c = cache(1 << 20);
    let before = c.dump(NOW, &mut 10).blocks_free;
    assert!(put(&c, &req(0), &fresh(600), &[1u8; 4000], NOW), "under the default object limit of a 1 MiB budget");
    assert!(c.dump(NOW, &mut 10).blocks_free < before);
}

#[test]
fn the_values_of_the_headers_it_varies_on_are_not_shown() {
    let c = cache_with(CacheConfig { max_age: 3600, process_vary: true, ..CacheConfig::new(1 << 20) });
    let varies = fresh(600).h("vary", "referer");
    let with = |value: &'static str| req(0).h("referer", value);
    assert!(put(&c, &with("https://a.test/?token=secret"), &varies, b"a", NOW));
    assert!(put(&c, &with("https://b.test/"), &varies, b"b", NOW));
    assert!(put(&c, &req(1), &fresh(600), b"c", NOW));
    let d = c.dump(NOW, &mut 10);
    let vary: Vec<u64> = d.entries.iter().map(|e| e.vary).collect();
    assert_eq!(vary[0], 0, "does not vary");
    assert!(vary[1] != 0 && vary[2] != 0 && vary[1] != vary[2], "{vary:x?}");
    assert!(!format!("{d:?}").contains("secret"));
}

#[test]
fn a_cache_that_is_cleared_has_nothing_and_takes_nothing_that_was_asked_for_before() {
    let forgotten = std::sync::Arc::default();
    let cache = || uniproxy_cache::Cache::sharing(uniproxy_cache::CacheConfig::new(1 << 20), std::sync::Arc::clone(&forgotten)).unwrap();
    let (mine, other, elsewhere) = (cache(), cache(), crate::common::cache(1 << 20));
    let page = |target| Req::get("a.test", target);
    let resp = Resp::ok().h("cache-control", "max-age=60");
    for c in [&mine, &other, &elsewhere] {
        assert!(put(c, &page("/a"), &resp, b"x", NOW));
    }
    let on_its_way = expect_miss(page("/b").lookup(&mine, NOW));
    uniproxy_cache::register(vec![("a.test".into(), mine.clone()), ("b.test".into(), elsewhere.clone())]);
    assert_eq!((uniproxy_cache::clear_mine(Some("c.test")), uniproxy_cache::clear_mine(Some("a.test"))), (None, Some(1)));
    assert!(!store(on_its_way, &resp, b"old", NOW));
    for c in [&mine, &other] {
        expect_miss(page("/a").lookup(c, NOW));
    }
    expect_hit(page("/a").lookup(&elsewhere, NOW));
    assert_eq!((mine.stats().entries, mine.stats().bytes), (0, 0));
    assert!(put(&mine, &page("/a"), &resp, b"new", NOW));
    assert_eq!(uniproxy_cache::clear_mine(None), Some(2));
}
