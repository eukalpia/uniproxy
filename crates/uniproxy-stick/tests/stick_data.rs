//! Data type semantics on a table: counters, rates against hand-computed HAProxy values,
//! gpc/gpt actions, conn_cur through the track guard, typed setters, and filters.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use uniproxy_stick::{Condition, DataType, Filter, Key, KeyType, Op, RemoteUpdate, RemoteValue, StickError, StickTable, TableOptions, TableSchema, Value};

const P: u32 = 1000;

fn ip(last: u8) -> Key<'static> {
    Key::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
}

/// A table with one of every scalar type, plus the rate types on 1 s periods.
fn full_table() -> StickTable {
    let s = TableSchema {
        name: "full".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 1024,
        expire: Duration::from_secs(60),
        nopurge: false,
        peers: false,
        gpc_rate_len: 0,
        data: vec![
            (DataType::ServerId, None),
            (DataType::Gpt0, None),
            (DataType::Gpc0, None),
            (DataType::Gpc0Rate, Some(P)),
            (DataType::Gpc1, None),
            (DataType::Gpc1Rate, Some(P)),
            (DataType::ConnCnt, None),
            (DataType::ConnRate, Some(P)),
            (DataType::ConnCur, None),
            (DataType::SessCnt, None),
            (DataType::SessRate, Some(P)),
            (DataType::HttpReqCnt, None),
            (DataType::HttpReqRate, Some(P)),
            (DataType::HttpErrCnt, None),
            (DataType::HttpErrRate, Some(P)),
            (DataType::HttpFailCnt, None),
            (DataType::HttpFailRate, Some(P)),
            (DataType::BytesInCnt, None),
            (DataType::BytesInRate, Some(P)),
            (DataType::BytesOutCnt, None),
            (DataType::BytesOutRate, Some(P)),
            (DataType::GlitchCnt, None),
            (DataType::GlitchRate, Some(P)),
        ],
    };
    StickTable::with_shards(s, 4).unwrap()
}

#[test]
fn conn_counters_and_rate_on_a_fresh_entry() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(1), 0).unwrap();
    for _ in 0..3 {
        e.on_conn(0);
    }
    assert_eq!(e.get(DataType::ConnCnt, 0), Some(Value::Uint(3)));
    assert_eq!(e.get(DataType::ConnRate, 0), Some(Value::Uint(3)));
    // 3 events in the bucket that started at 0: at t=999 the weight is 1, total 3000.
    assert_eq!(e.get(DataType::ConnRate, 999), Some(Value::Uint(3)));
    // At t=1500 the bucket weighs (2000 - 1500) / 1000 = 1/2: total = 3 * 500 = 1500 -> 1.
    assert_eq!(e.get(DataType::ConnRate, 1500), Some(Value::Uint(1)));
    // At t=2000 the window is empty: 0.
    assert_eq!(e.get(DataType::ConnRate, 2000), Some(Value::Uint(0)));
}

#[test]
fn rate_reads_use_the_flapping_correction() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(2), 0).unwrap();
    e.on_conn(0);
    // Raw total would give 0 at t=1500; HAProxy's read path reports 1 for one event.
    assert_eq!(e.get(DataType::ConnRate, 1500), Some(Value::Uint(1)));
}

#[test]
fn session_http_glitch_counters_bump_count_and_rate_together() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(3), 0).unwrap();
    e.on_sess(0);
    e.on_sess(0);
    e.on_http_req(0);
    e.on_http_req(0);
    e.on_http_req(0);
    e.on_http_req(0);
    e.on_http_req(0);
    e.on_http_err(0);
    e.on_http_fail(0);
    e.on_http_fail(0);
    e.on_glitches(0, 1);
    assert_eq!(e.get(DataType::SessCnt, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::SessRate, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::HttpReqCnt, 0), Some(Value::Uint(5)));
    // 5 events at t=0, read at 1500: 5 * 500 / 1000 = 2.5, floored to 2.
    assert_eq!(e.get(DataType::HttpReqRate, 1500), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::HttpErrCnt, 0), Some(Value::Uint(1)));
    assert_eq!(e.get(DataType::HttpErrRate, 0), Some(Value::Uint(1)));
    assert_eq!(e.get(DataType::HttpFailCnt, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::HttpFailRate, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::GlitchCnt, 0), Some(Value::Uint(1)));
    assert_eq!(e.get(DataType::GlitchRate, 0), Some(Value::Uint(1)));
}

#[test]
fn byte_counters_are_64_bit_and_rates_count_bytes() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(4), 0).unwrap();
    e.on_bytes_in(0, 1500);
    assert_eq!(e.get(DataType::BytesInRate, 0), Some(Value::Uint(1500)));
    // Both keep all 64 bits.
    e.on_bytes_in(0, 1 << 33);
    assert_eq!(
        e.get(DataType::BytesInCnt, 0),
        Some(Value::Ull(1500 + (1 << 33)))
    );
    assert_eq!(e.get(DataType::BytesInRate, 0), Some(Value::Ull(1500 + (1 << 33))));
    e.on_bytes_out(0, 700);
    assert_eq!(e.get(DataType::BytesOutCnt, 0), Some(Value::Ull(700)));
    assert_eq!(e.get(DataType::BytesOutRate, 0), Some(Value::Uint(700)));
}

#[test]
fn gpc_actions_increment_counter_and_rate_then_clear_counter() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(5), 0).unwrap();
    assert_eq!(e.inc_gpc(0, 0), Some(1));
    assert_eq!(e.inc_gpc(0, 0), Some(2));
    assert_eq!(e.inc_gpc(1, 0), Some(1));
    assert_eq!(e.get(DataType::Gpc0, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::Gpc0Rate, 0), Some(Value::Uint(2)));
    assert_eq!(e.get(DataType::Gpc1, 0), Some(Value::Uint(1)));
    assert_eq!(e.get(DataType::Gpc1Rate, 0), Some(Value::Uint(1)));
    assert_eq!(e.inc_gpc(2, 0), None, "no gpc2 in this table");

    assert!(e.clr_gpc(0, 0));
    assert_eq!(e.get(DataType::Gpc0, 0), Some(Value::Uint(0)));
    // Clearing the counter leaves its rate, as HAProxy's clr-gpc0 does.
    assert_eq!(e.get(DataType::Gpc0Rate, 0), Some(Value::Uint(2)));
}

#[test]
fn gpt0_is_set_and_read() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(6), 0).unwrap();
    assert!(e.set_gpt(0, 7, 0));
    assert_eq!(e.get(DataType::Gpt0, 0), Some(Value::Uint(7)));
    assert!(!e.set_gpt(1, 9, 0), "a scalar gpt0 has one element");
}

#[test]
fn conn_cur_follows_the_track_guard() {
    let t = full_table();
    let g = t.track(&ip(7), 0).unwrap();
    let g2 = t.track(&ip(7), 0).unwrap();
    assert_eq!(g.conn_cur(), 2);
    assert_eq!(g.get(DataType::ConnCur, 0), Some(Value::Uint(2)));
    drop(g);
    assert_eq!(g2.conn_cur(), 1);
    drop(g2);
    let e = t.lookup(&ip(7)).unwrap().unwrap();
    assert_eq!(e.conn_cur(), 0);
    assert_eq!(
        e.get(DataType::ConnCnt, 0),
        Some(Value::Uint(0)),
        "track alone is not a connection"
    );
}

#[test]
fn server_id_is_signed_and_set_by_name() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(8), 0).unwrap();
    e.set_by_name("server_id", Value::Sint(-5), 0).unwrap();
    assert_eq!(e.get(DataType::ServerId, 0), Some(Value::Sint(-5)));
    assert_eq!(e.get_by_name("server_id", 0), Some(Value::Sint(-5)));
}

#[test]
fn set_by_name_accepts_counters_and_rejects_rates_and_missing_types() {
    let t = full_table();
    let e = t.lookup_or_insert(&ip(9), 0).unwrap();
    e.set_by_name("conn_cnt", Value::Uint(100), 0).unwrap();
    assert_eq!(e.get_by_name("conn_cnt", 0), Some(Value::Uint(100)));
    assert!(matches!(
        e.set_by_name("conn_rate", Value::Uint(3), 0),
        Err(StickError::NotSettable(DataType::ConnRate))
    ));
    assert!(matches!(
        e.set_by_name("conn_cnt", Value::Ull(1), 0),
        Err(StickError::BadValue(DataType::ConnCnt))
    ));

    let small = TableSchema {
        name: "small".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 4,
        expire: Duration::from_secs(1),
        nopurge: false,
        peers: false,
        data: vec![(DataType::ConnCnt, None)],
        gpc_rate_len: 0,
    };
    let s = StickTable::with_shards(small, 1).unwrap();
    let e = s.lookup_or_insert(&ip(1), 0).unwrap();
    assert!(matches!(
        e.set_by_name("gpc0", Value::Uint(1), 0),
        Err(StickError::NoData(DataType::Gpc0))
    ));
    assert_eq!(
        e.get(DataType::Gpc0, 0),
        None,
        "unconfigured types read as absent"
    );
}

#[test]
fn arrays_index_their_elements() {
    let s = TableSchema {
        name: "arr".into(),
        key_type: KeyType::Integer,
        key_len: 0,
        size: 8,
        expire: Duration::from_secs(1),
        nopurge: false,
        peers: false,
        data: vec![
            (DataType::Gpc, Some(2)),
            (DataType::GpcRate, Some(P)),
            (DataType::Gpt, Some(3)),
        ],
        gpc_rate_len: 2,
    };
    let t = StickTable::with_shards(s, 1).unwrap();
    let e = t.lookup_or_insert(&Key::Int(1), 0).unwrap();
    assert_eq!(
        e.inc_gpc(0, 0),
        Some(1),
        "gpc0 falls back to gpc[0] when there is no gpc0"
    );
    assert_eq!(e.inc_gpc(1, 0), Some(1));
    assert_eq!(e.get_elem(DataType::Gpc, 0, 0), Some(Value::Uint(1)));
    assert_eq!(e.get_elem(DataType::Gpc, 1, 0), Some(Value::Uint(1)));
    assert_eq!(e.get_elem(DataType::GpcRate, 1, 0), Some(Value::Uint(1)));
    assert_eq!(e.get_elem(DataType::GpcRate, 0, 0), Some(Value::Uint(1)));
    assert_eq!(
        e.get_elem(DataType::Gpc, 2, 0),
        None,
        "index past the array"
    );

    assert!(e.set_gpt(2, 9, 0));
    assert!(!e.set_gpt(3, 9, 0));
    assert_eq!(e.get_elem(DataType::Gpt, 2, 0), Some(Value::Uint(9)));
    assert_eq!(
        e.get(DataType::Gpt0, 0),
        Some(Value::Uint(0)),
        "gpt0 falls back to gpt[0]"
    );
}

#[test]
fn entries_matching_filters_on_data_values() {
    let t = full_table();
    for (last, hits) in [(1u8, 1u32), (2, 3), (3, 0)] {
        let e = t.lookup_or_insert(&ip(last), 0).unwrap();
        for _ in 0..hits {
            e.on_http_req(0);
        }
    }
    let filter = Filter::new(vec![Condition {
        ty: DataType::HttpReqCnt,
        index: 0,
        op: Op::Gt,
        value: 0,
    }]);
    let mut keys: Vec<Vec<u8>> = t
        .entries_matching(&filter, 0)
        .into_iter()
        .map(|e| e.key().to_vec())
        .collect();
    keys.sort();
    assert_eq!(keys, vec![vec![10, 0, 0, 1], vec![10, 0, 0, 2]]);

    let both = Filter::parse(&["data.http_req_cnt", "ge", "2"]).unwrap();
    assert_eq!(t.entries_matching(&both, 0).len(), 1);
    assert!(Filter::parse(&["data.nope", "eq", "1"]).is_err());
    assert!(Filter::parse(&["data.http_req_cnt", "approx", "1"]).is_err());
}

#[test]
fn op_parse_uses_haproxy_names() {
    assert_eq!(Op::parse("eq"), Some(Op::Eq));
    assert_eq!(Op::parse("ne"), Some(Op::Ne));
    assert_eq!(Op::parse("lt"), Some(Op::Lt));
    assert_eq!(Op::parse("le"), Some(Op::Le));
    assert_eq!(Op::parse("gt"), Some(Op::Gt));
    assert_eq!(Op::parse("ge"), Some(Op::Ge));
    assert_eq!(Op::parse("=="), None);
}

/// A peer has 32 bits for a rate: blocks of bytes fit where the bytes do not. Nothing else is counted in blocks.
#[test]
fn rates_of_bytes_go_to_peers_in_blocks() {
    let options = TableOptions { byte_block: 1024, ..TableOptions::default() };
    let [here, there] = [(); 2].map(|()| full_table().with_options(options));
    let sent = 5 << 33;
    let e = here.lookup_or_insert(&ip(4), 0).unwrap();
    e.on_bytes_out(0, sent);
    e.on_http_req(0);
    let (bytes, requests) = (e.freq(DataType::BytesOutRate, 0).unwrap(), e.freq(DataType::HttpReqRate, 0).unwrap());
    assert_eq!((bytes.curr, requests.curr), ((sent / 1024) as u32, 1));
    let update = |ty, freq| RemoteUpdate { ty, index: 0, value: RemoteValue::Freq(freq) };
    assert!(there.set_remote(&ip(4), 0, None, &[update(DataType::BytesOutRate, bytes), update(DataType::HttpReqRate, requests)]).unwrap());
    let got = there.lookup(&ip(4)).unwrap().unwrap();
    assert_eq!(got.get(DataType::BytesOutRate, 0), Some(Value::Ull(sent)));
    assert_eq!(got.get(DataType::HttpReqRate, 0), Some(Value::Uint(1)));
    // Without blocks the peer hears of no more than its 32 bits hold.
    let plain = full_table();
    let e = plain.lookup_or_insert(&ip(4), 0).unwrap();
    e.on_bytes_out(0, sent);
    assert_eq!(e.freq(DataType::BytesOutRate, 0).unwrap().curr, u32::MAX);
}
