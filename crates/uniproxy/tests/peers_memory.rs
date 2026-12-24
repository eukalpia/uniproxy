//! What a table with `peers` costs: the stick table itself, and the copy that the peers protocol
//! keeps of it. Ignored by default (it prints numbers): `cargo test -p uniproxy -- --ignored
//! peers_memory --nocapture`. The numbers are the resident size of this process before and after
//! inserting `N` keys, divided by `N`: an approximation, as the allocator keeps pages.

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::time::Duration;

use uniproxy_peers::table::Freq;
use uniproxy_peers::{DataSpec, DataType as PDataType, KeyType as PKeyType, Scalar, TableDef, TableStore};
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema};

const N: u32 = 100_000;

fn rss_kb() -> u64 {
    let out = Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
}

fn ip(i: u32) -> IpAddr {
    Ipv4Addr::from(0x0a00_0000 | i).into()
}

#[test]
#[ignore]
fn peers_memory_per_entry_of_the_table_and_of_its_copy() {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: N as usize,
        expire: Duration::from_secs(600),
        nopurge: false,
        peers: true,
        data: vec![(DataType::Gpc0, None), (DataType::ConnRate, Some(10_000)), (DataType::HttpReqRate, Some(10_000))],
        gpc_rate_len: 0,
    };
    let before = rss_kb();
    let table = StickTable::new(schema, 4).unwrap();
    for i in 0..N {
        table.lookup_or_insert(&Key::Ip(ip(i)), 1_000).unwrap();
    }
    let table_bytes = (rss_kb().saturating_sub(before) * 1024) as f64 / f64::from(N);

    let def = TableDef::new(
        "t",
        PKeyType::Ipv4,
        4,
        600_000,
        vec![
            DataSpec::new(PDataType::Gpc0),
            DataSpec::new(PDataType::ConnRate).with_period(10_000),
            DataSpec::new(PDataType::HttpReqRate).with_period(10_000),
        ],
    )
    .unwrap();
    let before = rss_kb();
    let mut copy = TableStore::with_capacity(def, N as usize);
    let freq = Freq { tick_ms: 1_000, curr: 3, prev: 2 };
    for i in 0..N {
        let key = u32::from(match ip(i) {
            IpAddr::V4(v) => v,
            IpAddr::V6(_) => unreachable!(),
        })
        .to_be_bytes();
        copy.upsert(1_000, &key, vec![vec![Scalar::Uint(i)], vec![Scalar::Freq(freq)], vec![Scalar::Freq(freq)]]).unwrap();
    }
    let copy_bytes = (rss_kb().saturating_sub(before) * 1024) as f64 / f64::from(N);
    println!("peers_memory: N={N} table={table_bytes:.0} B/entry copy={copy_bytes:.0} B/entry (gpc0, conn_rate(10s), http_req_rate(10s), ip keys)");
}
