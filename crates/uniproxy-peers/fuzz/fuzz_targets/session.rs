#![no_main]

use std::sync::{Arc, Mutex};

use libfuzzer_sys::fuzz_target;
use uniproxy_peers::session::{Role, Session};
use uniproxy_peers::store::TableStore;
use uniproxy_peers::table::{DataSpec, DataType, KeyType, TableDef};
use uniproxy_peers::varint::decode_varint;
use uniproxy_peers::wire::{Layout, parse_ack, parse_define, parse_frame, parse_switch, parse_update};

fn table(name: &str, key: KeyType, key_len: usize, data: Vec<DataSpec>) -> Arc<Mutex<TableStore>> {
    Arc::new(Mutex::new(TableStore::new(
        TableDef::new(name, key, key_len, 60_000, data).unwrap(),
    )))
}

fuzz_target!(|data: &[u8]| {
    // Codec layer: none of these may panic on any input.
    let _ = decode_varint(data);
    if let Ok(Some((frame, _))) = parse_frame(data) {
        let _ = parse_ack(frame.body);
        let _ = parse_switch(frame.body);
        if let Ok(d) = parse_define(frame.body) {
            if let Some(layout) = Layout::from_define(&d) {
                let _ = parse_update(frame.kind, frame.body, 1_000, &layout);
            }
        }
        let layout = Layout {
            key_type: KeyType::Str,
            key_len: 8,
            data: vec![
                (DataType::Gpc0, 1),
                (DataType::Gpc0Rate, 1),
                (DataType::Gpt, 2),
                (DataType::ServerKey, 1),
            ],
        };
        let _ = parse_update(frame.kind, frame.body, 1_000, &layout);
    }

    // Session layer: a receiver with local tables, fed the fuzz bytes after a valid hello.
    // The first byte picks the chunk size, so reads are split in different places.
    let mut s = Session::new(Role::Accept, "b", "a").unwrap().with_known_peers(&["a"]);
    let _ = s.add_table(table("hdr", KeyType::Str, 8, vec![
        DataSpec::new(DataType::Gpc0),
        DataSpec::new(DataType::Gpc0Rate).with_period(1000),
        DataSpec::new(DataType::Gpt).with_nbelem(2),
    ]));
    let _ = s.add_table(table("conn", KeyType::Ipv4, 4, vec![DataSpec::new(DataType::ConnCnt)]));
    s.on_tick(0);
    s.feed(b"HAProxyS 2.1\nb\na 0 1\n");
    while s.poll_output().is_some() {}
    let chunk = data.first().map_or(1, |b| usize::from(*b % 64) + 1);
    for (i, piece) in data.chunks(chunk).enumerate() {
        s.on_tick(1_000 + i as u64 * 500);
        s.feed(piece);
        while s.poll_output().is_some() {}
        if s.is_closed() {
            break;
        }
    }
});
