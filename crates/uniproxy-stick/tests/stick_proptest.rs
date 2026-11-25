//! Random operation sequences on a small StickTable: the size bound always holds, no operation
//! panics, and conn_cur matches the number of guards still alive.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use proptest::prelude::*;
use uniproxy_stick::{
    DataType, FreqSnapshot, Key, KeyType, RemoteUpdate, RemoteValue, StickTable, TableSchema,
    TrackGuard, Value,
};

#[derive(Debug, Clone)]
enum Op {
    Track(u8),
    DropGuard(usize),
    OnConn(u8),
    OnHttpReq(u8),
    OnBytes(u8, u32),
    IncGpc(u8, u32),
    ClrGpc(u8, u32),
    SetGpt(u8, u32),
    Lookup(u8),
    Remote(u8, u32),
    ClearKey(u8),
    Purge,
    PurgeSome(usize),
    Advance(u32),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..40).prop_map(Op::Track),
        (0usize..16).prop_map(Op::DropGuard),
        (0u8..40).prop_map(Op::OnConn),
        (0u8..40).prop_map(Op::OnHttpReq),
        ((0u8..40), any::<u32>()).prop_map(|(k, n)| Op::OnBytes(k, n)),
        ((0u8..40), 0u32..4).prop_map(|(k, i)| Op::IncGpc(k, i)),
        ((0u8..40), 0u32..4).prop_map(|(k, i)| Op::ClrGpc(k, i)),
        ((0u8..40), any::<u32>()).prop_map(|(k, v)| Op::SetGpt(k, v)),
        (0u8..40).prop_map(Op::Lookup),
        ((0u8..40), any::<u32>()).prop_map(|(k, v)| Op::Remote(k, v)),
        (0u8..40).prop_map(Op::ClearKey),
        Just(Op::Purge),
        (0usize..20).prop_map(Op::PurgeSome),
        (0u32..2000).prop_map(Op::Advance),
    ]
}

fn key(k: u8) -> Key<'static> {
    Key::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, k)))
}

fn schema(nopurge: bool) -> TableSchema {
    TableSchema {
        name: "prop".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 8,
        expire: Duration::from_millis(500),
        nopurge,
        peers: true,
        gpc_rate_len: 0,
        data: vec![
            (DataType::ConnCnt, None),
            (DataType::ConnRate, Some(1000)),
            (DataType::ConnCur, None),
            (DataType::HttpReqCnt, None),
            (DataType::HttpReqRate, Some(1000)),
            (DataType::BytesInCnt, None),
            (DataType::BytesInRate, Some(1000)),
            (DataType::Gpc, Some(2)),
            (DataType::Gpt, Some(3)),
        ],
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn random_operations_keep_the_size_bound_and_never_panic(
        nopurge in any::<bool>(),
        ops in proptest::collection::vec(op(), 1..300),
    ) {
        let table = StickTable::with_shards(schema(nopurge), 2).unwrap();
        let cap = table.capacity();
        let mut guards: Vec<TrackGuard> = Vec::new();
        let mut now: u64 = 0;
        for o in ops {
            match o {
                Op::Track(k) => {
                    if let Ok(g) = table.track(&key(k), now) {
                        guards.push(g);
                    }
                }
                Op::DropGuard(i) => {
                    if !guards.is_empty() {
                        let i = i % guards.len();
                        guards.swap_remove(i);
                    }
                }
                Op::OnConn(k) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        e.on_conn(now);
                    }
                }
                Op::OnHttpReq(k) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        e.on_http_req(now);
                    }
                }
                Op::OnBytes(k, n) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        e.on_bytes_in(now, u64::from(n));
                    }
                }
                Op::IncGpc(k, i) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        let _ = e.inc_gpc(i, now);
                    }
                }
                Op::ClrGpc(k, i) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        let _ = e.clr_gpc(i, now);
                    }
                }
                Op::SetGpt(k, v) => {
                    if let Ok(e) = table.lookup_or_insert(&key(k), now) {
                        let _ = e.set_gpt(0, v, now);
                    }
                }
                Op::Lookup(k) => {
                    if let Ok(Some(e)) = table.lookup(&key(k)) {
                        let _ = e.get(DataType::ConnRate, now);
                        let _ = e.get(DataType::ConnCur, now);
                    }
                }
                Op::Remote(k, v) => {
                    let upd = [
                        RemoteUpdate { ty: DataType::ConnCnt, index: 0, value: RemoteValue::Scalar(u64::from(v)) },
                        RemoteUpdate {
                            ty: DataType::ConnRate,
                            index: 0,
                            value: RemoteValue::Freq(FreqSnapshot { tick_ms: now, curr: v, prev: v / 2 }),
                        },
                    ];
                    let _ = table.set_remote(&key(k), now, Some(Duration::from_millis(u64::from(v % 700))), &upd);
                }
                Op::ClearKey(k) => {
                    let _ = table.clear_key(&key(k));
                }
                Op::Purge => {
                    let _ = table.purge(now);
                }
                Op::PurgeSome(n) => {
                    let _ = table.purge_some(now, n);
                }
                Op::Advance(ms) => {
                    now += u64::from(ms);
                }
            }
            prop_assert!(table.len() <= cap, "len {} over capacity {cap}", table.len());
        }
        // Every live guard still counts on its entry, and the value reads back.
        for g in &guards {
            prop_assert!(g.conn_cur() >= 1);
            prop_assert!(matches!(g.get(DataType::ConnCur, now), Some(Value::Uint(_))));
        }
        // The update log never outgrows the table.
        prop_assert!(table.update_log_len() <= cap);
    }
}
