//! Malformed and hostile input on an established session. Every rule here is a hardening
//! rule; peers.c either does the same thing (error message + close) or the case is noted.

use std::sync::{Arc, Mutex};

use uniproxy_peers::session::{CloseReason, Event, Role, Session};
use uniproxy_peers::store::TableStore;
use uniproxy_peers::table::{DataSpec, DataType, KeyType, Scalar, TableDef};
use uniproxy_peers::varint::encode_varint;
use uniproxy_peers::wire::{CLASS_CONTROL, CTRL_RESYNC_FINISHED, CTRL_RESYNC_PARTIAL};

fn frame(class: u8, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![class, kind];
    if kind & 0x80 != 0 {
        encode_varint(&mut f, body.len() as u64);
    }
    f.extend_from_slice(body);
    f
}

fn drain(s: &mut Session) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(f) = s.poll_output() {
        v.push(f);
    }
    v
}

/// Accept side, established, with one local table "t" (Str key of 4 bytes, Gpc0 + Gpt[2]).
fn receiver() -> (Session, Arc<Mutex<TableStore>>) {
    let def = TableDef::new(
        "t",
        KeyType::Str,
        4,
        60_000,
        vec![
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::Gpt).with_nbelem(2),
        ],
    )
    .unwrap();
    let store = Arc::new(Mutex::new(TableStore::new(def)));
    let mut b = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    b.add_table(Arc::clone(&store)).unwrap();
    b.feed(b"HAProxyS 2.1\nb\na 0 1\n");
    drain(&mut b);
    assert!(b.is_established());
    (b, store)
}

fn define_body(
    id: u64,
    name: &[u8],
    key_type: u64,
    key_len: u64,
    bits: u64,
    expire: Option<u64>,
    params: &[u8],
) -> Vec<u8> {
    let mut b = Vec::new();
    encode_varint(&mut b, id);
    encode_varint(&mut b, name.len() as u64);
    b.extend_from_slice(name);
    encode_varint(&mut b, key_type);
    encode_varint(&mut b, key_len);
    encode_varint(&mut b, bits);
    if let Some(e) = expire {
        encode_varint(&mut b, e);
    }
    b.extend_from_slice(params);
    b
}

/// A define for "t" that matches the receiver: Str key of 4, Gpc0 (bit 2) and Gpt (bit 22).
fn matching_define(id: u64) -> Vec<u8> {
    // bits = 4 | 1<<22 ; Gpt params: id 22, nbelem 2.
    define_body(id, b"t", 6, 4, 4 | (1 << 22), Some(60_000), &[22, 2])
}

#[test]
fn unknown_message_class_is_rejected_with_protocol_error() {
    let (mut b, _) = receiver();
    let ev = b.feed(&[0x07, 0x00]);
    assert_eq!(ev, vec![Event::Closed(CloseReason::ProtocolError)]);
    assert_eq!(drain(&mut b), vec![vec![0x01, 0x00]]);
    assert!(b.is_closed());
}

#[test]
fn reserved_class_255_is_rejected() {
    let (mut b, _) = receiver();
    b.feed(&[0xff, 0x00]);
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
    assert_eq!(drain(&mut b), vec![vec![0x01, 0x00]]);
}

#[test]
fn peer_error_messages_close_the_session() {
    let (mut b, _) = receiver();
    b.feed(&[0x01, 0x00]);
    assert_eq!(b.close_reason(), Some(&CloseReason::PeerProtocolError));
    assert!(drain(&mut b).is_empty());

    let (mut b, _) = receiver();
    b.feed(&[0x01, 0x01]);
    assert_eq!(b.close_reason(), Some(&CloseReason::PeerSizeLimit));
}

#[test]
fn body_larger_than_64_kib_gets_size_limit_error() {
    let (mut b, _) = receiver();
    let mut hdr = vec![0x0a, 0x82];
    encode_varint(&mut hdr, 65_537);
    b.feed(&hdr);
    assert_eq!(b.close_reason(), Some(&CloseReason::SizeLimit));
    assert_eq!(drain(&mut b), vec![vec![0x01, 0x01]]);
}

#[test]
fn body_of_exactly_64_kib_is_within_the_limit() {
    // Unknown stick-table type 0x87 is skipped by length, not treated as an error.
    let (mut b, _) = receiver();
    let body = vec![0u8; 65_536];
    let ev = b.feed(&frame(0x0a, 0x87, &body));
    assert!(ev.is_empty());
    assert!(b.is_established());
}

#[test]
fn unknown_stick_table_type_is_skipped() {
    let (mut b, _) = receiver();
    let ev = b.feed(&frame(0x0a, 0x87, &[1, 2, 3]));
    assert!(ev.is_empty());
    assert!(b.is_established());
}

#[test]
fn unknown_control_and_error_types_are_ignored() {
    let (mut b, _) = receiver();
    assert!(b.feed(&[0x00, 0x09, 0x01, 0x09]).is_empty());
    assert!(b.is_established());
}

#[test]
fn define_with_empty_or_long_name_is_a_protocol_error() {
    let (mut b, _) = receiver();
    b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, b"", 6, 4, 4, Some(1), &[]),
    ));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));

    let (mut b, _) = receiver();
    let long = vec![b'n'; 257];
    b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, &long, 6, 4, 4, Some(1), &[]),
    ));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn define_with_table_id_zero_is_a_protocol_error() {
    let (mut b, _) = receiver();
    b.feed(&frame(0x0a, 0x82, &matching_define(0)));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn define_without_expire_is_a_protocol_error() {
    let (mut b, _) = receiver();
    b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, b"t", 6, 4, 4, None, &[]),
    ));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn define_array_with_zero_or_too_many_elements_is_rejected() {
    for n in [0u64, 101] {
        let (mut b, _) = receiver();
        let body = define_body(1, b"t", 6, 4, 1 << 22, Some(1), &[22, n as u8]);
        b.feed(&frame(0x0a, 0x82, &body));
        assert_eq!(
            b.close_reason(),
            Some(&CloseReason::ProtocolError),
            "nbelem {n}"
        );
    }
}

#[test]
fn define_array_params_with_wrong_type_id_is_rejected() {
    let (mut b, _) = receiver();
    let body = define_body(1, b"t", 6, 4, 1 << 22, Some(1), &[23, 2]);
    b.feed(&frame(0x0a, 0x82, &body));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn define_with_truncated_frequency_period_is_rejected() {
    // Gpc0Rate (id 3) is a frequency counter: its param (period) is missing.
    let (mut b, _) = receiver();
    let body = define_body(1, b"t", 6, 4, 1 << 3, Some(1), &[3]);
    b.feed(&frame(0x0a, 0x82, &body));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn define_with_unknown_key_type_is_ignored_not_fatal() {
    let (mut b, _) = receiver();
    let ev = b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, b"t", 9, 4, 4, Some(1), &[]),
    ));
    assert_eq!(
        ev,
        vec![Event::TableDefined {
            table: 1,
            name: "t".into(),
            matched: false
        }]
    );
    assert!(b.is_established());
}

#[test]
fn define_with_unknown_data_bit_is_ignored_not_fatal() {
    let (mut b, _) = receiver();
    let ev = b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, b"t", 6, 4, 1 << 40, Some(1), &[]),
    ));
    assert_eq!(
        ev,
        vec![Event::TableDefined {
            table: 1,
            name: "t".into(),
            matched: false
        }]
    );
    assert!(b.is_established());
}

#[test]
fn define_for_an_unknown_table_name_is_ignored() {
    let (mut b, _) = receiver();
    let ev = b.feed(&frame(
        0x0a,
        0x82,
        &define_body(1, b"nope", 6, 4, 4, Some(1), &[]),
    ));
    assert_eq!(
        ev,
        vec![Event::TableDefined {
            table: 1,
            name: "nope".into(),
            matched: false
        }]
    );
}

#[test]
fn too_many_distinct_remote_tables_is_rejected() {
    let (mut b, _) = receiver();
    for id in 1..=256u64 {
        let ev = b.feed(&frame(
            0x0a,
            0x82,
            &define_body(id, b"x", 6, 4, 4, Some(1), &[]),
        ));
        assert!(ev.iter().all(|e| !matches!(e, Event::Closed(_))), "id {id}");
    }
    b.feed(&frame(
        0x0a,
        0x82,
        &define_body(257, b"x", 6, 4, 4, Some(1), &[]),
    ));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn update_before_any_definition_is_ignored() {
    let (mut b, store) = receiver();
    let upd = frame(0x0a, 0x81, &[1, b'a', 0, 0, 0, 0, 0, 0]);
    assert!(b.feed(&upd).is_empty());
    assert!(b.is_established());
    assert_eq!(store.lock().unwrap().len(), 0);
}

#[test]
fn update_key_longer_than_the_table_key_is_rejected() {
    let (mut b, _) = receiver();
    b.feed(&frame(0x0a, 0x82, &matching_define(1)));
    // Incremental update: key length 5 > key_len 4.
    let body = [5, b'a', b'b', b'c', b'd', b'e', 0x00, 0x00, 0x00];
    b.feed(&frame(0x0a, 0x81, &body));
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn truncated_update_body_is_rejected() {
    let (mut b, _) = receiver();
    b.feed(&frame(0x0a, 0x82, &matching_define(1)));
    // Timed-less update with an identifier, but the body is 1 byte: the id needs 4.
    b.feed(&[0x0a, 0x80, 0x01, 0x00]);
    assert_eq!(b.close_reason(), Some(&CloseReason::ProtocolError));
}

#[test]
fn update_with_trailing_bytes_is_accepted() {
    // peers.c skips unknown trailing bytes after a message (forward compatibility).
    let (mut b, store) = receiver();
    b.feed(&frame(0x0a, 0x82, &matching_define(1)));
    // id 1 (explicit), key "abcd" (kept as "abc": the length of the keys counts a NUL), gpc0 = 5,
    // Gpt = [1, 2], then two extra bytes.
    let body = [0, 0, 0, 1, 4, b'a', b'b', b'c', b'd', 5, 1, 2, 0xaa, 0xbb];
    let ev = b.feed(&frame(0x0a, 0x80, &body));
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::EntryUpdated { update_id: 1, .. })),
        "{ev:?}"
    );
    assert_eq!(
        store.lock().unwrap().get(b"abc").unwrap()[0],
        vec![Scalar::Uint(5)]
    );
}

#[test]
fn server_key_data_type_is_parsed_and_dropped() {
    // Bits 2 (gpc0) and 19 (server_key). server_key is a dict: varint length (0 = absent).
    let (mut b, store) = receiver();
    let body = define_body(1, b"t", 6, 4, (1 << 2) | (1 << 19), Some(1), &[]);
    let ev = b.feed(&frame(0x0a, 0x82, &body));
    assert!(ev.contains(&Event::TableDefined {
        table: 1,
        name: "t".into(),
        matched: true
    }));
    // key "abcd", gpc0 = 9, server_key absent (00).
    let upd = [0, 0, 0, 3, 4, b'a', b'b', b'c', b'd', 9, 0];
    b.feed(&frame(0x0a, 0x80, &upd));
    assert!(b.is_established());
    assert_eq!(
        store.lock().unwrap().get(b"abc").unwrap()[0],
        vec![Scalar::Uint(9)]
    );
}

#[test]
fn ack_for_an_unknown_table_is_ignored() {
    let (mut b, _) = receiver();
    assert!(b.feed(&[0x0a, 0x84, 0x05, 0x63, 0, 0, 0, 1]).is_empty());
    assert!(b.is_established());
}

#[test]
fn switch_to_an_unknown_table_stops_updates_until_the_next_define() {
    let (mut b, store) = receiver();
    b.feed(&frame(0x0a, 0x82, &matching_define(1)));
    b.feed(&[0x0a, 0x83, 0x01, 0x09]);
    let body = [0, 0, 0, 1, 4, b'a', b'b', b'c', b'd', 5, 1, 2];
    assert!(b.feed(&frame(0x0a, 0x80, &body)).is_empty());
    assert_eq!(store.lock().unwrap().len(), 0);
}

#[test]
fn heartbeat_from_peer_is_reported() {
    let (mut b, _) = receiver();
    assert_eq!(b.feed(&[0x00, 0x04]), vec![Event::Heartbeat]);
}

#[test]
fn resync_finished_flood_without_a_request_costs_nothing() {
    // A peer that is not being learned from may not make us answer or report: 2 bytes each, so
    // a flood of them would otherwise queue a confirmation and an event for every one.
    let (mut b, _) = receiver();
    let flood: Vec<u8> = [CLASS_CONTROL, CTRL_RESYNC_FINISHED].repeat(10_000);
    assert_eq!(b.feed(&flood), Vec::new());
    assert_eq!(b.feed(&[CLASS_CONTROL, CTRL_RESYNC_PARTIAL]), Vec::new());
    assert!(drain(&mut b).is_empty(), "no confirmation for a resync nobody asked for");
}
