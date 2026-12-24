//! Byte-exact message encoding and decoding. Each expected byte string is built by hand from
//! the code it mirrors in `reference/haproxy/src/peers.c`; the derivation is in the comment.
//!
//! Frame header: class byte, type byte, and for type >= 0x80 an encoded body length.
//! Classes: control 0, error 1, stick-table 10. Stick-table types: update 0x80,
//! incremental update 0x81, define 0x82, switch 0x83, ack 0x84, timed update 0x85,
//! timed incremental update 0x86.

use uniproxy_peers::table::{DataSpec, DataType, Freq, KeyType, Scalar, TableDef};
use uniproxy_peers::wire::{
    CLASS_CONTROL, CLASS_ERROR, CLASS_STICKTABLE, CTRL_HEARTBEAT, CTRL_RESYNC_CONFIRM,
    CTRL_RESYNC_FINISHED, CTRL_RESYNC_PARTIAL, CTRL_RESYNC_REQUEST, ERR_PROTOCOL, ERR_SIZE_LIMIT,
    Layout, OutUpdate, control_frame, encode_ack_frame, encode_define_frame, encode_switch_frame,
    encode_update_frame, error_frame, parse_ack, parse_define, parse_frame, parse_switch,
    parse_update,
};

const STKT_UPDATE: u8 = 0x80;
const STKT_INCUPDATE: u8 = 0x81;
const STKT_DEFINE: u8 = 0x82;
const STKT_ACK: u8 = 0x84;
const STKT_UPDATE_TIMED: u8 = 0x85;
const STKT_INCUPDATE_TIMED: u8 = 0x86;

fn def_str_gpc0_gpc0rate_conncnt() -> TableDef {
    TableDef::new(
        "t",
        KeyType::Str,
        16,
        30_000,
        vec![
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::Gpc0Rate).with_period(10_000),
            DataSpec::new(DataType::ConnCnt),
        ],
    )
    .unwrap()
}

#[test]
fn control_messages_are_two_bytes() {
    // peers.c: peer_prepare_control_msg writes {class, type} and nothing else.
    assert_eq!(control_frame(CTRL_RESYNC_REQUEST), [CLASS_CONTROL, 0]);
    assert_eq!(control_frame(CTRL_RESYNC_FINISHED), [CLASS_CONTROL, 1]);
    assert_eq!(control_frame(CTRL_RESYNC_PARTIAL), [CLASS_CONTROL, 2]);
    assert_eq!(control_frame(CTRL_RESYNC_CONFIRM), [CLASS_CONTROL, 3]);
    assert_eq!(control_frame(CTRL_HEARTBEAT), [CLASS_CONTROL, 4]);
}

#[test]
fn error_messages_are_two_bytes() {
    // peers.c: peer_send_error_protomsg {1, 0}, peer_send_error_size_limitmsg {1, 1}.
    assert_eq!(error_frame(ERR_PROTOCOL), [CLASS_ERROR, 0]);
    assert_eq!(error_frame(ERR_SIZE_LIMIT), [CLASS_ERROR, 1]);
}

#[test]
fn ack_message() {
    // peer_prepare_ackmsg: encode_varint(remote_id) then htonl(last_get), header {10, 0x84}.
    // remote_id 3 -> 03; update 0x01020304 -> 01 02 03 04; body 5 bytes -> length 05.
    assert_eq!(
        encode_ack_frame(3, 0x0102_0304),
        [0x0a, 0x84, 0x05, 0x03, 0x01, 0x02, 0x03, 0x04]
    );
    let frame = encode_ack_frame(3, 0x0102_0304);
    let (f, used) = parse_frame(&frame).unwrap().unwrap();
    assert_eq!(
        (f.class, f.kind, used),
        (CLASS_STICKTABLE, STKT_ACK, frame.len())
    );
    assert_eq!(parse_ack(f.body), Ok((3, 0x0102_0304)));
}

#[test]
fn switch_message_is_a_define_type_on_the_wire() {
    // peer_prepare_switchmsg writes msg[1] = PEER_MSG_STKT_DEFINE (0x82), not 0x83. The
    // table id is encoded with encode_varint(local_id); here 5 -> 05, length 1.
    assert_eq!(encode_switch_frame(5), [0x0a, 0x83, 0x01, 0x05]);
    let (f, _) = parse_frame(&[0x0a, 0x83, 0x01, 0x05]).unwrap().unwrap();
    assert_eq!(parse_switch(f.body), Ok(5));
}

#[test]
fn define_message_with_scalar_array_and_frequency_params() {
    // peer_prepare_switchmsg (the define path):
    //   varint local_id                  01
    //   varint name length, name         01 74                ("t")
    //   varint key type (STR = 6)        06
    //   varint key size                  10 (16)
    //   varint data bitfield             gpc0 = bit 2, gpc0_rate = bit 3, conn_cnt = bit 4 -> 0x1c
    //   varint expire (ms)               30000 -> f0 c4 0d
    //   params in bit order, only for array or frequency types:
    //     gpc0_rate (id 3, freq):        03, period 10000 -> f0 e2 03
    //   body = 1+1+1+1+1+1+3+4 = 13 bytes -> length 0d.
    let frame = encode_define_frame(1, &def_str_gpc0_gpc0rate_conncnt());
    assert_eq!(
        frame,
        [
            0x0a, 0x82, 0x0d, //
            0x01, 0x01, 0x74, 0x06, 0x10, 0x1c, 0xf0, 0xc4, 0x0d, //
            0x03, 0xf0, 0xe2, 0x03,
        ]
    );
}

#[test]
fn define_message_with_array_type() {
    // Gpt is an array (id 22) with 2 elements, no period. Bitfield 1 << 22 = 0x400000
    // -> varint f0 f1 fe 0e (checked: 240 + 0xf1<<4 + 0xfe<<11 + 0x0e<<18 = 4194304).
    // Params: id 22 -> 16, nbelem 2 -> 02. Body: 1+2+1+1+4+3+2 = 14 bytes -> length 0e.
    let def = TableDef::new(
        "t",
        KeyType::Str,
        16,
        30_000,
        vec![DataSpec::new(DataType::Gpt).with_nbelem(2)],
    )
    .unwrap();
    assert_eq!(
        encode_define_frame(1, &def),
        [
            0x0a, 0x82, 0x0e, //
            0x01, 0x01, 0x74, 0x06, 0x10, 0xf0, 0xf1, 0xfe, 0x0e, 0xf0, 0xc4, 0x0d, //
            0x16, 0x02,
        ]
    );
}

#[test]
fn define_round_trip_through_parse_define() {
    let frame = encode_define_frame(7, &def_str_gpc0_gpc0rate_conncnt());
    let (f, used) = parse_frame(&frame).unwrap().unwrap();
    assert_eq!(
        (f.class, f.kind, used),
        (CLASS_STICKTABLE, STKT_DEFINE, frame.len())
    );
    let d = parse_define(f.body).unwrap();
    assert_eq!(d.local_id, 7);
    assert_eq!(d.name, b"t");
    assert_eq!(d.key_type, 6);
    assert_eq!(d.key_len, 16);
    assert_eq!(d.expire_ms, 30_000);
    assert!(!d.unknown_bits);
    let types: Vec<(DataType, u32, u32)> = d
        .data
        .iter()
        .map(|w| (w.ty, w.nbelem, w.period_ms))
        .collect();
    assert_eq!(
        types,
        [
            (DataType::Gpc0, 1, 0),
            (DataType::Gpc0Rate, 1, 10_000),
            (DataType::ConnCnt, 1, 0)
        ]
    );
}

#[test]
fn update_with_identifier_str_key_and_frequency() {
    // peer_prepare_updatemsg, use_identifier=1, use_timed=0 -> type 0x80:
    //   htonl(update id 1)                    00 00 00 01
    //   varint strlen, key "ab"               02 61 62
    //   gpc0 = 7 (uint, varint)               07
    //   gpc0_rate freq (age, curr, prev)      age = now - tick = 1000 - 700 = 300 -> fc 03
    //                                         curr 2 -> 02, prev 1 -> 01
    //   body = 4+3+1+2+1+1 = 12 bytes -> length 0c.
    let def = TableDef::new(
        "t",
        KeyType::Str,
        16,
        30_000,
        vec![
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::Gpc0Rate).with_period(1000),
        ],
    )
    .unwrap();
    let values = vec![
        vec![Scalar::Uint(7)],
        vec![Scalar::Freq(Freq {
            tick_ms: 700,
            curr: 2,
            prev: 1,
        })],
    ];
    let frame = encode_update_frame(
        1000,
        &def,
        &OutUpdate {
            update_id: Some(1),
            expire_ms: None,
            key: b"ab",
            values: &values,
        },
    );
    assert_eq!(
        frame,
        [
            0x0a,
            STKT_UPDATE,
            0x0c, //
            0x00,
            0x00,
            0x00,
            0x01,
            0x02,
            0x61,
            0x62,
            0x07,
            0xfc,
            0x03,
            0x02,
            0x01,
        ]
    );
}

#[test]
fn timed_incremental_update_with_ipv4_key() {
    // use_identifier=0, use_timed=1 -> type 0x86. Body order: [id if any] [expire htonl] key data.
    //   expire 6000 ms -> htonl 00 00 17 70
    //   key 10.0.0.1 as 4 raw bytes            0a 00 00 01
    //   conn_cnt = 0x1234 -> f4 94 01
    //   body = 4+4+3 = 11 bytes -> length 0b.
    let def = TableDef::new(
        "v4",
        KeyType::Ipv4,
        4,
        60_000,
        vec![DataSpec::new(DataType::ConnCnt)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Uint(0x1234)]];
    let frame = encode_update_frame(
        0,
        &def,
        &OutUpdate {
            update_id: None,
            expire_ms: Some(6000),
            key: &[10, 0, 0, 1],
            values: &values,
        },
    );
    assert_eq!(
        frame,
        [
            0x0a,
            STKT_INCUPDATE_TIMED,
            0x0b, //
            0x00,
            0x00,
            0x17,
            0x70,
            0x0a,
            0x00,
            0x00,
            0x01,
            0xf4,
            0x94,
            0x01,
        ]
    );
}

#[test]
fn sint_key_and_signed_value() {
    // Integer key: htonl(read_u32(key)) -> ff ff ff ff for -1. ServerId is SINT:
    // encode_varint((int)-1) -> the int is converted to uint64, i.e. 0xffff_ffff_ffff_ffff,
    // ten bytes. Use value 1 here: 01. Update with id 2: body 4+4+1 = 9 -> length 09.
    let def = TableDef::new(
        "s",
        KeyType::Sint,
        4,
        60_000,
        vec![DataSpec::new(DataType::ServerId)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Sint(1)]];
    let frame = encode_update_frame(
        0,
        &def,
        &OutUpdate {
            update_id: Some(2),
            expire_ms: None,
            key: &[0xff, 0xff, 0xff, 0xff],
            values: &values,
        },
    );
    assert_eq!(
        frame,
        [
            0x0a,
            STKT_UPDATE,
            0x09,
            0x00,
            0x00,
            0x00,
            0x02,
            0xff,
            0xff,
            0xff,
            0xff,
            0x01
        ]
    );
}

#[test]
fn negative_server_id_uses_ten_bytes() {
    // (int)-1 widened to uint64 is 0xffff_ffff_ffff_ffff, which takes 10 varint bytes.
    let def = TableDef::new(
        "s",
        KeyType::Sint,
        4,
        60_000,
        vec![DataSpec::new(DataType::ServerId)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Sint(-1)]];
    let frame = encode_update_frame(
        0,
        &def,
        &OutUpdate {
            update_id: Some(1),
            expire_ms: None,
            key: &[0, 0, 0, 9],
            values: &values,
        },
    );
    // header(2) + len(1) + id(4) + key(4) + 10 value bytes = 21 body bytes minus 0 = 4+4+10.
    assert_eq!(frame[2], 18);
    let (f, _) = parse_frame(&frame).unwrap().unwrap();
    let layout = Layout::from_define(&parse_define(&def_define_body(&def)).unwrap()).unwrap();
    let up = parse_update(f.kind, f.body, 0, &layout).unwrap();
    assert_eq!(up.values[0].1, vec![Scalar::Sint(-1)]);
}

fn def_define_body(def: &TableDef) -> Vec<u8> {
    let frame = encode_define_frame(1, def);
    parse_frame(&frame).unwrap().unwrap().0.body.to_vec()
}

#[test]
fn bin_key_is_raw_and_array_elements_follow_each_other() {
    // Bin key is key_size raw bytes. Gpt array with 2 elements: each one varint in order.
    // Incremental update 0x81 with key "xyz" and gpc0 = 0: body 3+1 = 4 -> length 04.
    let def = TableDef::new(
        "b",
        KeyType::Bin,
        3,
        60_000,
        vec![DataSpec::new(DataType::Gpc0)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Uint(0)]];
    let frame = encode_update_frame(
        0,
        &def,
        &OutUpdate {
            update_id: None,
            expire_ms: None,
            key: b"xyz",
            values: &values,
        },
    );
    assert_eq!(frame, [0x0a, STKT_INCUPDATE, 0x04, 0x78, 0x79, 0x7a, 0x00]);

    let arr = TableDef::new(
        "a",
        KeyType::Str,
        8,
        60_000,
        vec![DataSpec::new(DataType::Gpt).with_nbelem(2)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Uint(3), Scalar::Uint(4)]];
    let frame = encode_update_frame(
        0,
        &arr,
        &OutUpdate {
            update_id: None,
            expire_ms: None,
            key: b"k",
            values: &values,
        },
    );
    // key: 01 6b ; array elements: 03 04 ; body 4 -> length 04.
    assert_eq!(frame, [0x0a, STKT_INCUPDATE, 0x04, 0x01, 0x6b, 0x03, 0x04]);
}

#[test]
fn update_round_trip_each_type_of_key_and_value() {
    let def = TableDef::new(
        "mix",
        KeyType::Ipv6,
        16,
        60_000,
        vec![
            DataSpec::new(DataType::Gpc0),
            DataSpec::new(DataType::BytesInCnt),
            DataSpec::new(DataType::BytesInRate).with_period(5000),
            DataSpec::new(DataType::GpcRate)
                .with_nbelem(2)
                .with_period(1000),
        ],
    )
    .unwrap();
    let key = [1u8; 16];
    let values = vec![
        vec![Scalar::Uint(u32::MAX)],
        vec![Scalar::Ull(u64::MAX - 5)],
        vec![Scalar::Freq(Freq {
            tick_ms: 9000,
            curr: 40,
            prev: 2,
        })],
        vec![
            Scalar::Freq(Freq {
                tick_ms: 9_500,
                curr: 1,
                prev: 0,
            }),
            Scalar::Freq(Freq {
                tick_ms: 8_000,
                curr: 0,
                prev: 9,
            }),
        ],
    ];
    let now = 10_000;
    let frame = encode_update_frame(
        now,
        &def,
        &OutUpdate {
            update_id: Some(77),
            expire_ms: Some(123),
            key: &key,
            values: &values,
        },
    );
    assert_eq!(frame[1], STKT_UPDATE_TIMED);
    let (f, used) = parse_frame(&frame).unwrap().unwrap();
    assert_eq!(used, frame.len());
    let layout = Layout::from_define(&parse_define(&def_define_body(&def)).unwrap()).unwrap();
    let up = parse_update(f.kind, f.body, now, &layout).unwrap();
    assert_eq!(up.update_id, Some(77));
    assert_eq!(up.expire_ms, Some(123));
    assert_eq!(up.key, key);
    let got: Vec<Vec<Scalar>> = up.values.iter().map(|(_, v)| v.clone()).collect();
    assert_eq!(got, values);
}

#[test]
fn update_type_byte_follows_flags() {
    let def = TableDef::new(
        "x",
        KeyType::Str,
        4,
        1000,
        vec![DataSpec::new(DataType::Gpc0)],
    )
    .unwrap();
    let values = vec![vec![Scalar::Uint(1)]];
    let ty = |id, exp| {
        let f = encode_update_frame(
            0,
            &def,
            &OutUpdate {
                update_id: id,
                expire_ms: exp,
                key: b"a",
                values: &values,
            },
        );
        f[1]
    };
    assert_eq!(ty(Some(1), None), STKT_UPDATE);
    assert_eq!(ty(None, None), STKT_INCUPDATE);
    assert_eq!(ty(Some(1), Some(5)), STKT_UPDATE_TIMED);
    assert_eq!(ty(None, Some(5)), STKT_INCUPDATE_TIMED);
}

#[test]
fn decoding_an_incomplete_frame_asks_for_more() {
    let frame = encode_define_frame(1, &def_str_gpc0_gpc0rate_conncnt());
    for cut in 0..frame.len() {
        assert_eq!(parse_frame(&frame[..cut]), Ok(None), "cut {cut}");
    }
    let (_, used) = parse_frame(&frame).unwrap().unwrap();
    assert_eq!(used, frame.len());
}

/// A frequency age larger than the receiver's clock (a new process after a restart, or a hostile
/// peer) must decode to a tick of 0, not to a value with the top bit set: the stick table reads
/// that bit as its rotation lock, and a counter with it set never returns.
#[test]
fn frequency_age_older_than_the_clock_decodes_to_zero_not_to_a_locked_tick() {
    let def = TableDef::new("age", KeyType::Ipv4, 4, 60_000, vec![DataSpec::new(DataType::HttpReqRate).with_period(10_000)]).unwrap();
    let key = [10u8, 0, 0, 1];
    let values = vec![vec![Scalar::Freq(Freq { tick_ms: 0, curr: 7, prev: 1 })]];
    // Encoded at 10 s: the age of a tick at 0 is 10 000 ms.
    let frame = encode_update_frame(10_000, &def, &OutUpdate { update_id: None, expire_ms: None, key: &key, values: &values });
    let (f, _) = parse_frame(&frame).unwrap().unwrap();
    let layout = Layout::from_define(&parse_define(&def_define_body(&def)).unwrap()).unwrap();
    // Decoded at 5 s, where the age is larger than the clock.
    let up = parse_update(f.kind, f.body, 5_000, &layout).unwrap();
    let got = match up.values[0].1[0] {
        Scalar::Freq(f) => f,
        other => panic!("not a frequency: {other:?}"),
    };
    assert_eq!(got.tick_ms, 0);
    assert_eq!((got.curr, got.prev), (7, 1));
}
