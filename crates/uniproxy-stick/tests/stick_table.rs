//! StickTable: expiry and touch, size eviction versus nopurge, the update log, remote updates,
//! clear, and concurrent tracking from four threads.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use uniproxy_stick::{
    DataType, FreqSnapshot, Key, KeyType, RemoteUpdate, RemoteValue, StickError, StickTable,
    TableSchema, Value,
};

const P: u32 = 1000;

fn ip(i: u32) -> Key<'static> {
    Key::Ip(IpAddr::V4(Ipv4Addr::from(i)))
}

fn schema(
    size: usize,
    expire_ms: u64,
    nopurge: bool,
    peers: bool,
    data: Vec<(DataType, Option<u32>)>,
) -> TableSchema {
    TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size,
        expire: Duration::from_millis(expire_ms),
        nopurge,
        peers,
        data,
        gpc_rate_len: 0,
    }
}

fn plain(size: usize, expire_ms: u64) -> StickTable {
    StickTable::with_shards(
        schema(
            size,
            expire_ms,
            false,
            false,
            vec![(DataType::HttpReqCnt, None)],
        ),
        1,
    )
    .unwrap()
}

#[test]
fn touch_refreshes_expiry_and_purge_removes_idle_entries() {
    let t = plain(16, 1000);
    t.lookup_or_insert(&ip(1), 0).unwrap().on_http_req(0);
    t.lookup_or_insert(&ip(2), 500).unwrap().on_http_req(500);
    assert_eq!(t.purge(999), 0);
    assert_eq!(t.purge(1000), 1, "entry touched at 0 expires at 1000");
    assert_eq!(t.len(), 1);
    // lookup_or_insert is a touch: key 2 moves to 1200 + 1000 = 2200.
    t.lookup_or_insert(&ip(2), 1200).unwrap();
    assert_eq!(t.purge(2000), 0);
    assert_eq!(t.purge(2200), 1);
    assert!(t.is_empty());
}

#[test]
fn reads_do_not_refresh_expiry() {
    let t = plain(16, 1000);
    let e = t.lookup_or_insert(&ip(1), 0).unwrap();
    e.on_conn(0);
    // Reading the entry and looking it up at 900 must not push the expiry back.
    let _ = t
        .lookup(&ip(1))
        .unwrap()
        .unwrap()
        .get(DataType::HttpReqCnt, 900);
    assert_eq!(t.lookup(&ip(1)).unwrap().unwrap().expire_at(), 1000);
    assert_eq!(t.purge(1000), 1);
}

#[test]
fn lookup_after_expiry_starts_a_fresh_entry() {
    let t = plain(16, 1000);
    let e = t.lookup_or_insert(&ip(1), 0).unwrap();
    e.on_http_req(0);
    e.on_http_req(0);
    assert_eq!(e.get(DataType::HttpReqCnt, 0), Some(Value::Uint(2)));
    let fresh = t.lookup_or_insert(&ip(1), 5000).unwrap();
    assert_eq!(fresh.get(DataType::HttpReqCnt, 5000), Some(Value::Uint(0)));
    assert_eq!(fresh.expire_at(), 6000);
}

#[test]
fn pinned_entry_is_not_purged_and_is_requeued_at_expiry() {
    let t = plain(16, 1000);
    let g = t.track(&ip(1), 0).unwrap();
    assert_eq!(t.purge(5000), 0, "a tracked entry is in use");
    assert_eq!(
        t.lookup(&ip(1)).unwrap().unwrap().expire_at(),
        6000,
        "requeued from the purge time"
    );
    drop(g);
    assert_eq!(t.purge(5999), 0);
    assert_eq!(t.purge(6000), 1);
}

#[test]
fn purge_some_is_incremental_and_respects_the_budget() {
    let t = StickTable::with_shards(
        schema(1000, 1000, false, false, vec![(DataType::HttpReqCnt, None)]),
        4,
    )
    .unwrap();
    for i in 0..100 {
        t.lookup_or_insert(&ip(i), 0).unwrap();
    }
    let mut total = 0;
    let mut calls = 0;
    while total < 100 {
        let n = t.purge_some(1000, 10);
        assert!(n <= 10, "budget exceeded: {n}");
        total += n;
        calls += 1;
        assert!(calls < 200, "purge_some made no progress");
    }
    assert!(calls >= 10, "a budget of 10 needs at least 10 calls");
    assert!(t.is_empty());
}

#[test]
fn size_limit_evicts_the_oldest_expiring_entry() {
    // One shard, size 3, expire 1000 ms. Expiry order is insertion order here.
    let t = plain(3, 1000);
    t.lookup_or_insert(&ip(1), 0).unwrap();
    t.lookup_or_insert(&ip(2), 100).unwrap();
    t.lookup_or_insert(&ip(3), 200).unwrap();
    t.lookup_or_insert(&ip(4), 300).unwrap();
    assert_eq!(t.len(), 3);
    assert!(
        t.lookup(&ip(1)).unwrap().is_none(),
        "oldest expiry (1000) goes first"
    );
    assert!(t.lookup(&ip(2)).unwrap().is_some());
    // Touching key 2 moves its expiry to 1500, so key 3 is now the oldest.
    t.lookup_or_insert(&ip(2), 500).unwrap();
    t.lookup_or_insert(&ip(5), 600).unwrap();
    assert!(t.lookup(&ip(3)).unwrap().is_none());
    assert_eq!(t.len(), 3);
}

#[test]
fn nopurge_refuses_new_keys_when_full_but_still_expires() {
    let t = StickTable::with_shards(
        schema(2, 1000, true, false, vec![(DataType::HttpReqCnt, None)]),
        1,
    )
    .unwrap();
    t.lookup_or_insert(&ip(1), 0).unwrap();
    t.lookup_or_insert(&ip(2), 100).unwrap();
    assert!(matches!(
        t.lookup_or_insert(&ip(3), 200),
        Err(StickError::Full)
    ));
    assert_eq!(t.len(), 2);
    assert!(t.lookup(&ip(1)).unwrap().is_some(), "nothing was evicted");
    // Once key 1 has expired, expiry frees its slot even with nopurge.
    t.lookup_or_insert(&ip(3), 1000).unwrap();
    assert!(t.lookup(&ip(1)).unwrap().is_none());
    assert_eq!(t.len(), 2);
}

#[test]
fn full_table_of_tracked_entries_refuses_new_keys() {
    let t = plain(2, 60_000);
    let g1 = t.track(&ip(1), 0).unwrap();
    let g2 = t.track(&ip(2), 0).unwrap();
    assert!(matches!(t.track(&ip(3), 0), Err(StickError::Full)));
    drop(g1);
    let g3 = t
        .track(&ip(3), 0)
        .expect("an untracked entry can be evicted");
    assert!(t.lookup(&ip(2)).unwrap().is_some());
    drop(g2);
    drop(g3);
}

#[test]
fn clear_and_clear_key_remove_entries() {
    let t = plain(16, 60_000);
    for i in 1..=3 {
        t.lookup_or_insert(&ip(i), 0).unwrap();
    }
    assert!(t.clear_key(&ip(1)).unwrap());
    assert!(!t.clear_key(&ip(1)).unwrap());
    assert_eq!(t.len(), 2);
    assert_eq!(t.clear(), 2);
    assert!(t.is_empty());
}

#[test]
fn update_log_orders_by_id_and_keeps_one_entry_per_key() {
    let t = StickTable::with_shards(
        schema(100, 60_000, false, true, vec![(DataType::ConnCnt, None)]),
        1,
    )
    .unwrap();
    t.lookup_or_insert(&ip(1), 0).unwrap().on_conn(0); // id 1 (lookup_or_insert counts as a change)
    t.lookup_or_insert(&ip(2), 0).unwrap().on_conn(0);
    t.lookup_or_insert(&ip(1), 0).unwrap().on_conn(0);
    let all: Vec<(u64, Vec<u8>)> = t
        .updates_since(0)
        .map(|r| (r.id, r.entry.key().to_vec()))
        .collect();
    let ids: Vec<u64> = all.iter().map(|(id, _)| *id).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "ids increase: {ids:?}");
    assert_eq!(all.len(), 2, "key 1 appears once, under its latest id");
    assert_eq!(all[0].1, vec![0, 0, 0, 2]);
    assert_eq!(all[1].1, vec![0, 0, 0, 1]);
    let last = t.localupdate();
    assert_eq!(t.updates_since(last).count(), 0);
    assert_eq!(t.updates_since(all[0].0).count(), 1);
    assert_eq!(t.all_updates().count(), 2);
    assert_eq!(t.update_log_len(), 2);
}

#[test]
fn update_log_drops_evicted_and_purged_entries() {
    let t = StickTable::with_shards(
        schema(2, 1000, false, true, vec![(DataType::ConnCnt, None)]),
        1,
    )
    .unwrap();
    t.lookup_or_insert(&ip(1), 0).unwrap();
    t.lookup_or_insert(&ip(2), 0).unwrap();
    t.lookup_or_insert(&ip(3), 0).unwrap(); // evicts key 1
    let keys: Vec<Vec<u8>> = t.all_updates().map(|r| r.entry.key().to_vec()).collect();
    assert_eq!(keys.len(), 2);
    assert!(!keys.contains(&vec![0, 0, 0, 1]));
    assert_eq!(t.purge(1000), 2);
    assert_eq!(t.update_log_len(), 0);
}

#[test]
fn update_log_is_bounded_by_the_table_size() {
    let t = StickTable::with_shards(
        schema(64, 60_000, false, true, vec![(DataType::ConnCnt, None)]),
        4,
    )
    .unwrap();
    for i in 0..10_000u32 {
        t.lookup_or_insert(&ip(i), u64::from(i))
            .unwrap()
            .on_conn(u64::from(i));
    }
    assert!(t.len() <= 64);
    assert!(
        t.update_log_len() <= 64,
        "log holds at most one record per entry"
    );
    assert_eq!(t.all_updates().count(), t.update_log_len());
}

#[test]
fn log_is_off_without_peers_but_ids_still_count() {
    let t = plain(16, 60_000);
    t.lookup_or_insert(&ip(1), 0).unwrap().on_http_req(0);
    assert_eq!(t.all_updates().count(), 0);
    assert_eq!(t.update_log_len(), 0);
    assert_eq!(
        t.localupdate(),
        2,
        "lookup_or_insert and on_http_req are two changes"
    );
}

#[test]
fn remote_updates_apply_values_but_are_not_relogged() {
    let s = schema(
        16,
        60_000,
        false,
        true,
        vec![
            (DataType::ConnCnt, None),
            (DataType::ConnRate, Some(P)),
            (DataType::ConnCur, None),
            (DataType::Gpc0, None),
        ],
    );
    let t = StickTable::with_shards(s, 1).unwrap();
    let applied = t
        .set_remote(
            &ip(9),
            100,
            Some(Duration::from_millis(400)),
            &[
                RemoteUpdate {
                    ty: DataType::ConnCnt,
                    index: 0,
                    value: RemoteValue::Scalar(7),
                },
                RemoteUpdate {
                    ty: DataType::ConnRate,
                    index: 0,
                    value: RemoteValue::Freq(FreqSnapshot {
                        tick_ms: 100,
                        curr: 10,
                        prev: 0,
                    }),
                },
                RemoteUpdate {
                    ty: DataType::ConnCur,
                    index: 0,
                    value: RemoteValue::Scalar(5),
                },
                RemoteUpdate {
                    ty: DataType::ConnCnt,
                    index: 0,
                    value: RemoteValue::Freq(FreqSnapshot::default()),
                },
            ],
        )
        .unwrap();
    assert!(applied);
    let e = t.lookup(&ip(9)).unwrap().unwrap();
    assert_eq!(
        e.get(DataType::ConnCnt, 600),
        Some(Value::Uint(7)),
        "mismatched kind is ignored"
    );
    assert_eq!(
        e.conn_cur(),
        0,
        "conn_cur is local and never applied from a peer"
    );
    assert_eq!(e.get(DataType::ConnRate, 600), Some(Value::Uint(10)));
    assert_eq!(
        e.expire_at(),
        500,
        "the peer's expiry is relative to the receive time"
    );
    assert_eq!(t.purge(499), 0);
    assert_eq!(t.purge(500), 1);
    assert_eq!(
        t.localupdate(),
        0,
        "remote values never enter the local update log"
    );
    assert_eq!(t.update_log_len(), 0);
}

#[test]
fn remote_insert_is_refused_when_full_and_nopurge() {
    let s = schema(1, 60_000, true, true, vec![(DataType::ConnCnt, None)]);
    let t = StickTable::with_shards(s, 1).unwrap();
    let upd = [RemoteUpdate {
        ty: DataType::ConnCnt,
        index: 0,
        value: RemoteValue::Scalar(1),
    }];
    assert!(t.set_remote(&ip(1), 0, None, &upd).unwrap());
    assert!(!t.set_remote(&ip(2), 0, None, &upd).unwrap());
    assert_eq!(t.len(), 1);
}

#[test]
fn remote_update_for_an_unconfigured_type_is_ignored() {
    let t = plain(16, 60_000);
    let upd = [RemoteUpdate {
        ty: DataType::Gpc1,
        index: 0,
        value: RemoteValue::Scalar(3),
    }];
    assert!(t.set_remote(&ip(1), 0, None, &upd).unwrap());
    assert_eq!(
        t.lookup(&ip(1)).unwrap().unwrap().get(DataType::Gpc1, 0),
        None
    );
}

#[test]
fn conn_cur_is_consistent_across_four_threads() {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 1000;
    let s = schema(4096, 60_000, false, false, vec![(DataType::ConnCur, None)]);
    let table = Arc::new(StickTable::new(s, THREADS).unwrap());
    let barrier = Arc::new(Barrier::new(THREADS + 1));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let guards: Vec<_> = (0..PER_THREAD)
                    .map(|_| table.track(&ip(42), 0).unwrap())
                    .collect();
                barrier.wait();
                barrier.wait();
                drop(guards);
            })
        })
        .collect();
    barrier.wait();
    let e = table.lookup(&ip(42)).unwrap().unwrap();
    assert_eq!(e.conn_cur(), (THREADS * PER_THREAD) as u32);
    barrier.wait();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(e.conn_cur(), 0);
}

#[test]
fn concurrent_counters_lose_no_events() {
    let s = schema(
        64,
        60_000,
        false,
        false,
        vec![
            (DataType::HttpReqCnt, None),
            (DataType::HttpReqRate, Some(P)),
        ],
    );
    let table = Arc::new(StickTable::new(s, 4).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let table = Arc::clone(&table);
            thread::spawn(move || {
                for _ in 0..1000 {
                    table.lookup_or_insert(&ip(1), 0).unwrap().on_http_req(0);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let e = table.lookup(&ip(1)).unwrap().unwrap();
    assert_eq!(e.get(DataType::HttpReqCnt, 0), Some(Value::Uint(4000)));
}

#[test]
fn explicit_touch_refreshes_expiry_and_reports_removal() {
    let t = plain(16, 1000);
    let e = t.lookup_or_insert(&ip(1), 0).unwrap();
    assert!(e.touch(800));
    assert_eq!(e.expire_at(), 1800);
    assert_eq!(t.purge(1799), 0);
    assert!(t.clear_key(&ip(1)).unwrap());
    assert!(!e.touch(900), "a removed entry reports false");
}

/// A peer gives the lifetime of its entries. The table's own expiry is the most it may be, as in
/// peers.c: a peer that asks for more must not keep entries for ever.
#[test]
fn a_remote_lifetime_is_capped_by_the_table_expiry() {
    let t = plain(16, 1000);
    let upd = [RemoteUpdate {
        ty: DataType::HttpReqCnt,
        index: 0,
        value: RemoteValue::Scalar(1),
    }];
    assert!(t.set_remote(&ip(1), 0, Some(Duration::from_secs(10_000_000)), &upd).unwrap());
    assert_eq!(t.purge(999), 0);
    assert_eq!(t.purge(1000), 1, "the table's expiry, not the peer's");
    assert!(t.is_empty());
}

#[test]
fn small_table_on_many_threads_keeps_distinct_keys_without_premature_eviction() {
    // 100-entry table across 16 threads must not shatter into 64 1-entry shards.
    let small = StickTable::new(
        schema(100, 60_000, false, false, vec![(DataType::HttpReqCnt, None)]),
        16,
    )
    .unwrap();
    assert_eq!(small.shards(), 1);
    for i in 0..50u32 {
        small.lookup_or_insert(&ip(i), 0).unwrap().on_http_req(0);
    }
    assert_eq!(small.len(), 50);
    for i in 0..50u32 {
        let e = small.lookup(&ip(i)).unwrap().expect("key must not be evicted");
        assert_eq!(e.get(DataType::HttpReqCnt, 0), Some(Value::Uint(1)));
    }

    // Honest heavy table still fans out across all 4 * threads shards.
    let large = StickTable::new(
        schema(8192, 60_000, false, false, vec![(DataType::HttpReqCnt, None)]),
        16,
    )
    .unwrap();
    assert_eq!(large.shards(), 64);
    assert_eq!(large.capacity(), 8192);
}

#[test]
fn purge_some_bounds_work_over_pinned_entries_and_handles_max_timestamp() {
    let t = StickTable::with_shards(
        schema(2000, 1000, false, false, vec![(DataType::HttpReqCnt, None)]),
        1,
    )
    .unwrap();
    let guards: Vec<_> = (0..500u32).map(|i| t.track(&ip(i), 0).unwrap()).collect();
    // 500 pinned entries expire at 1000, followed by 50 unpinned entries expiring at 1000.
    for i in 500..550u32 {
        t.lookup_or_insert(&ip(i), 0).unwrap();
    }
    // A single budgeted purge must not scan past its budget into the unpinned tail.
    assert_eq!(t.purge_some(1000, 10), 0);
    assert_eq!(t.len(), 550);

    // Full purge at u64::MAX must terminate instead of spinning on pinned entries.
    assert_eq!(t.purge(u64::MAX), 50);
    assert_eq!(t.len(), 500);
    drop(guards);
}

#[test]
fn lookup_live_treats_expired_entries_as_absent_and_keeps_pinned_and_live_ones() {
    let t = StickTable::with_shards(
        schema(4096, 1000, false, true, vec![(DataType::Gpt0, None)]),
        4,
    )
    .unwrap();
    t.lookup_or_insert(&ip(1), 0).unwrap().set_gpt(0, 7, 0);
    let pin = t.track(&ip(2), 0).unwrap();
    pin.set_gpt(0, 9, 0);

    // Live entry is returned without touching its expiry.
    let e = t.lookup_live(&ip(1), 999).unwrap().expect("still live at 999");
    assert_eq!(e.get(DataType::Gpt0, 999), Some(Value::Uint(7)));
    assert_eq!(e.expire_at(), 1000);

    // Once expired, an unpinned entry is absent and lazily removed from both table and update log.
    assert!(t.lookup_live(&ip(1), 1000).unwrap().is_none());
    assert_eq!(t.len(), 1);
    assert_eq!(t.update_log_len(), 1);
    assert_eq!(
        t.entries_matching(&uniproxy_stick::Filter::default(), 1000).len(),
        1
    );

    // A pinned entry remains live past its expiry timestamp.
    let kept = t.lookup_live(&ip(2), 5000).unwrap().expect("pinned stays live");
    assert_eq!(kept.get(DataType::Gpt0, 5000), Some(Value::Uint(9)));
    drop(pin);
    assert!(t.lookup_live(&ip(2), 5000).unwrap().is_none());
    assert!(t.is_empty());

    // Honest heavy use: thousands of active keys read via lookup_live all stay present.
    for i in 10..2010u32 {
        t.lookup_or_insert(&ip(i), 5000).unwrap().set_gpt(0, i, 5000);
    }
    for i in 10..2010u32 {
        let got = t.lookup_live(&ip(i), 5500).unwrap().expect("active key must stay live");
        assert_eq!(got.get(DataType::Gpt0, 5500), Some(Value::Uint(i)));
        assert_eq!(got.expire_at(), 6000, "lookup_live must not refresh expiry");
    }
    assert_eq!(t.len(), 2000);
}
