//! Table: memory bound under flood, expiry (purge and lazy), LRU eviction order,
//! connection-guard pinning, and cross-thread connection counting.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use uniproxy_stick::{StickKey, Table, TableConfig};

fn cfg(threads: usize, max_entries: usize, expire_ms: u64) -> TableConfig {
    TableConfig {
        threads,
        max_entries,
        expire: Duration::from_millis(expire_ms),
        rate_period: Duration::from_millis(1000),
    }
}

fn ip(i: u32) -> StickKey {
    StickKey::Ip(IpAddr::V4(Ipv4Addr::from(i)))
}

#[test]
fn table_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Table<StickKey>>();
    assert_send_sync::<uniproxy_stick::Entry>();
}

#[test]
fn max_entries_bounds_memory_under_million_key_flood() {
    const MAX: usize = 4096;
    let table: Table<StickKey> = Table::new(cfg(8, MAX, 3_600_000));
    assert!(table.capacity() <= MAX);
    for i in 0..1_000_000u32 {
        let e = table.lookup_or_insert(&ip(i), u64::from(i));
        assert!(e.is_some(), "no pinned entries, insert must succeed");
        if i % 997 == 0 {
            assert!(table.len() <= MAX, "len {} at i={i}", table.len());
        }
    }
    assert!(table.len() <= MAX);
    assert_eq!(table.len(), table.capacity());
}

#[test]
fn lru_keeps_recently_touched_and_evicts_idle() {
    // threads = 1 gives 4 shards of 16 entries. Keys hash randomly, so the test does
    // not assume which shard a key lands in. A key touched every 5 inserts stays among
    // the newest entries of its shard, while a key never touched again is evicted.
    let table: Table<StickKey> = Table::new(cfg(1, 64, 3_600_000));
    assert_eq!(table.shards(), 4);
    let hot = table.lookup_or_insert(&ip(0), 0).unwrap();
    let cold = table.lookup_or_insert(&ip(1_000_000), 0).unwrap();
    for t in 1..=2000u32 {
        table.lookup_or_insert(&ip(10 + t), u64::from(t));
        if t % 5 == 0 {
            table.lookup_or_insert(&ip(0), u64::from(t));
        }
    }
    assert!(table.len() <= 64);
    assert!(Arc::ptr_eq(
        &hot,
        &table.lookup_or_insert(&ip(0), 2001).unwrap()
    ));
    assert!(!Arc::ptr_eq(
        &cold,
        &table.lookup_or_insert(&ip(1_000_000), 2002).unwrap()
    ));
}

#[test]
fn purge_removes_only_idle_entries() {
    let table: Table<StickKey> = Table::new(cfg(1, 1024, 1000));
    for i in 0..100 {
        table.lookup_or_insert(&ip(i), 0);
    }
    for i in 0..50 {
        table.lookup_or_insert(&ip(i), 900); // refresh
    }
    assert_eq!(table.purge(1500), 50); // untouched 50..100 are 1500 ms idle
    assert_eq!(table.len(), 50);
    assert_eq!(table.purge(2000), 50); // refreshed ones are 1100 ms idle now
    assert_eq!(table.len(), 0);
}

#[test]
fn lookup_replaces_expired_entry_with_fresh_state() {
    let table: Table<StickKey> = Table::new(cfg(1, 1024, 1000));
    let old = table.lookup_or_insert(&ip(9), 0).unwrap();
    old.req_rate().add(0, 500);
    assert_eq!(old.req_rate().rate(0), 500);
    let fresh = table.lookup_or_insert(&ip(9), 5000).unwrap();
    assert!(!Arc::ptr_eq(&old, &fresh));
    assert_eq!(fresh.req_rate().rate(5000), 0);
    // The old Arc stays valid for whoever still holds it.
    assert_eq!(old.req_rate().rate(0), 500);
}

#[test]
fn live_connections_pin_entries() {
    let table: Table<StickKey> = Table::new(cfg(1, 1024, 1000));
    let guard = table.track_conn(&ip(10), 0).unwrap();
    assert_eq!(guard.entry().conn_cur(), 1);
    assert_eq!(table.purge(10_000), 0, "pinned entry must not expire");
    assert_eq!(table.len(), 1);
    drop(guard);
    assert_eq!(table.purge(10_000), 1);
    assert_eq!(table.len(), 0);
}

#[test]
fn full_table_of_pinned_entries_refuses_new_keys() {
    // max_entries 1 gives one shard with capacity 1.
    let table: Table<StickKey> = Table::new(cfg(8, 1, 1000));
    let guard = table.track_conn(&ip(1), 0).unwrap();
    assert!(
        table.track_conn(&ip(2), 0).is_none(),
        "cannot evict a pinned entry"
    );
    assert!(table.lookup_or_insert(&ip(2), 0).is_none());
    drop(guard);
    assert!(
        table.track_conn(&ip(2), 0).is_some(),
        "unpinned entry is evictable"
    );
}

#[test]
fn conn_guard_counts_across_threads() {
    const THREADS: usize = 8;
    const PER_THREAD: usize = 1000;
    let table: Arc<Table<StickKey>> = Arc::new(Table::new(cfg(THREADS, 4096, 60_000)));
    let key = ip(42);
    // Barrier with main thread: all guards are alive when main checks the count.
    let barrier = Arc::new(Barrier::new(THREADS + 1));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            let key = key.clone();
            thread::spawn(move || {
                let guards: Vec<_> = (0..PER_THREAD)
                    .map(|_| table.track_conn(&key, 0).unwrap())
                    .collect();
                barrier.wait();
                barrier.wait();
                drop(guards);
            })
        })
        .collect();
    barrier.wait();
    let entry = table.lookup_or_insert(&key, 0).unwrap();
    assert_eq!(entry.conn_cur(), (THREADS * PER_THREAD) as u32);
    barrier.wait();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(entry.conn_cur(), 0);
}

#[test]
fn gpc0_is_shared_and_atomic() {
    let table: Arc<Table<StickKey>> = Arc::new(Table::new(cfg(4, 64, 60_000)));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let table = Arc::clone(&table);
            thread::spawn(move || {
                for _ in 0..1000 {
                    table.lookup_or_insert(&ip(1), 0).unwrap().gpc0_add(1);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(table.lookup_or_insert(&ip(1), 0).unwrap().gpc0(), 4000);
}
