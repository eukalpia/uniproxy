//! The counter operations behind the stick fetches and actions: `add_gpc` (sc-add-gpc),
//! `inc_gpc` (its return value follows HAProxy's fetch), `take_gpc` (clr_gpc) and `updt_conn_cnt`.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema, Value};

const P: u32 = 1000;

fn key() -> Key<'static> {
    Key::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
}

fn table(data: Vec<(DataType, Option<u32>)>) -> StickTable {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 16,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        gpc_rate_len: 0,
        data,
    };
    StickTable::with_shards(schema, 1).unwrap()
}

#[test]
fn add_gpc_adds_in_one_step_and_the_rate_counts_the_events() {
    let t = table(vec![(DataType::Gpc0, None), (DataType::Gpc0Rate, Some(P))]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert!(e.add_gpc(0, 5, 0));
    assert_eq!(e.get(DataType::Gpc0, 0), Some(Value::Uint(5)));
    assert_eq!(e.get(DataType::Gpc0Rate, 0), Some(Value::Uint(5)));
    assert!(e.add_gpc(0, 0, 0), "adding nothing still succeeds when the counter is stored");
    assert_eq!(e.get(DataType::Gpc0, 0), Some(Value::Uint(5)));
}

#[test]
fn add_gpc_wraps_at_32_bits_as_haproxy_does() {
    let t = table(vec![(DataType::Gpc0, None)]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert!(e.add_gpc(0, u32::MAX - 1, 0));
    assert!(e.add_gpc(0, 3, 0));
    assert_eq!(e.get(DataType::Gpc0, 0), Some(Value::Uint(1)));
}

#[test]
fn add_gpc_does_nothing_when_the_table_stores_neither_counter_nor_rate() {
    let t = table(vec![(DataType::ConnCnt, None)]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert!(!e.add_gpc(0, 4, 0));
    assert!(!e.add_gpc(2, 4, 0));
}

#[test]
fn inc_gpc_on_a_rate_only_table_returns_the_current_bucket() {
    let t = table(vec![(DataType::Gpc0Rate, Some(P))]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert_eq!(e.inc_gpc(0, 0), Some(1));
    assert_eq!(e.inc_gpc(0, 0), Some(2));
    assert_eq!(e.inc_gpc(1, 0), None, "neither counter nor rate for gpc1");
}

#[test]
fn take_gpc_returns_the_old_value_and_clears_it() {
    let t = table(vec![(DataType::Gpc0, None), (DataType::Gpc0Rate, Some(P))]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert_eq!(e.inc_gpc(0, 0), Some(1));
    assert_eq!(e.take_gpc(0, 0), Some(1));
    assert_eq!(e.take_gpc(0, 0), Some(0));
    assert_eq!(e.take_gpc(2, 0), None);
}

#[test]
fn updt_conn_cnt_adds_one_and_needs_the_counter() {
    let t = table(vec![(DataType::ConnCnt, None)]);
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert_eq!(e.updt_conn_cnt(0), Some(1));
    assert_eq!(e.updt_conn_cnt(0), Some(2));

    let none = table(vec![(DataType::Gpc0, None)]);
    let e = none.lookup_or_insert(&key(), 0).unwrap();
    assert_eq!(e.updt_conn_cnt(0), None);
}

#[test]
fn gpc_rate_only_array_supports_indices_and_rejects_out_of_bounds_without_touching() {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 16,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        gpc_rate_len: 3,
        data: vec![(DataType::GpcRate, Some(P))],
    };
    let t = StickTable::with_shards(schema, 1).unwrap();
    let e = t.lookup_or_insert(&key(), 0).unwrap();
    assert_eq!(e.inc_gpc(2, 10), Some(1));
    assert!(e.add_gpc(2, 4, 10));
    assert_eq!(e.get_elem(DataType::GpcRate, 2, 10), Some(Value::Uint(5)));
    let exp_before = e.expire_at();
    // Out-of-bounds index must fail without refreshing expiry or recording a write.
    assert_eq!(e.inc_gpc(3, 5_000), None);
    assert!(!e.add_gpc(3, 1, 5_000));
    assert_eq!(e.expire_at(), exp_before);

    // Same for gpc and gpt arrays.
    let t2 = table(vec![(DataType::Gpc, Some(2)), (DataType::Gpt, Some(2))]);
    let e2 = t2.lookup_or_insert(&key(), 0).unwrap();
    let exp2 = e2.expire_at();
    assert!(!e2.add_gpc(2, 1, 5_000));
    assert!(!e2.set_gpt(2, 9, 5_000));
    assert_eq!(e2.expire_at(), exp2);
}
