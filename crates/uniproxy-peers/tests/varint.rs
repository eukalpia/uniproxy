//! Encoded integer ("varint") of HAProxy's peers protocol.
//!
//! Vectors are derived by hand from `encode_varint` in `include/haproxy/intops.h` and
//! `intdecode` in `src/peers.c`:
//!
//! - values below 240 are one byte, the value itself;
//! - otherwise the first byte is `(v & 0xff) | 0xf0`, then `v = (v - 240) >> 4`, and each
//!   following byte is `(v & 0x7f) | 0x80` with `v = (v - 128) >> 7`, the last byte being
//!   `v` itself (below 128).
//!
//! Worked example from `reference/haproxy/doc/peers.txt`: 0x1234 -> f4 94 01.

use uniproxy_peers::Error;
use uniproxy_peers::varint::{decode_varint, encode_varint};

fn enc(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(&mut out, v);
    out
}

#[test]
fn one_byte_below_240() {
    // 239 < 240: stored as is.
    assert_eq!(enc(0), [0x00]);
    assert_eq!(enc(1), [0x01]);
    assert_eq!(enc(239), [0xef]);
}

#[test]
fn two_bytes_from_240() {
    // 240: first = 0xf0 | 0x00 = 0xf0; v = (240-240)>>4 = 0 -> last byte 0x00.
    assert_eq!(enc(240), [0xf0, 0x00]);
    // 2287: first = 0xf0 | (2287 & 0xff = 0xef) = 0xff; v = (2287-240)>>4 = 127 -> 0x7f.
    assert_eq!(enc(2287), [0xff, 0x7f]);
}

#[test]
fn three_bytes_from_2288() {
    // 2288: first = 0xf0 | (2288 & 0xff = 0xf0) = 0xf0; v = 2048>>4 = 128.
    // 128 >= 128: byte (128 & 0x7f) | 0x80 = 0x80, v = 0; last byte 0x00.
    assert_eq!(enc(2288), [0xf0, 0x80, 0x00]);
}

#[test]
fn doc_example_0x1234() {
    // Same worked example as peers.txt: 0x1234 -> 0xf4 0x94 0x01.
    assert_eq!(enc(0x1234), [0xf4, 0x94, 0x01]);
}

#[test]
fn four_bytes_from_264432() {
    // 264431 is 3 bytes: first 0xff, v = 16511 -> 0xff, v = 127 -> 0x7f.
    assert_eq!(enc(264_431), [0xff, 0xff, 0x7f]);
    // 264432 is the first 4-byte value: first 0xf0, v = 16512 -> 0x80, v = 128 -> 0x80, v = 0.
    assert_eq!(enc(264_432), [0xf0, 0x80, 0x80, 0x00]);
}

#[test]
fn define_example_30000_and_10000() {
    // Used by the stick-table definition byte vectors in tests/wire.rs.
    // 30000: first 0xf0 (30000 & 0xff = 0x30 OR 0xf0 = 0xf0); v = 29760>>4 = 1860;
    //        1860 -> (1860 & 0x7f) | 0x80 = 0xc4, v = 1732>>7 = 13 -> 0x0d.
    assert_eq!(enc(30_000), [0xf0, 0xc4, 0x0d]);
    // 10000: first 0xf0; v = 9760>>4 = 610 -> (610 & 0x7f) | 0x80 = 0xe2, v = 482>>7 = 3.
    assert_eq!(enc(10_000), [0xf0, 0xe2, 0x03]);
}

#[test]
fn decode_fixed_vectors() {
    assert_eq!(decode_varint(&[0x00]), Ok((0, 1)));
    assert_eq!(decode_varint(&[0xef]), Ok((239, 1)));
    assert_eq!(decode_varint(&[0xf0, 0x00]), Ok((240, 2)));
    assert_eq!(decode_varint(&[0xff, 0x7f]), Ok((2287, 2)));
    assert_eq!(decode_varint(&[0xf0, 0x80, 0x00]), Ok((2288, 3)));
    assert_eq!(decode_varint(&[0xf4, 0x94, 0x01]), Ok((0x1234, 3)));
    assert_eq!(decode_varint(&[0xf0, 0xc4, 0x0d]), Ok((30_000, 3)));
    assert_eq!(decode_varint(&[0xf0, 0x80, 0x80, 0x00]), Ok((264_432, 4)));
}

#[test]
fn decode_stops_at_its_own_length() {
    // Trailing bytes belong to the next field and must not be consumed.
    assert_eq!(decode_varint(&[0x05, 0xf0, 0x00]), Ok((5, 1)));
    assert_eq!(decode_varint(&[0xf4, 0x94, 0x01, 0xff]), Ok((0x1234, 3)));
}

#[test]
fn decode_truncated_is_incomplete() {
    assert_eq!(decode_varint(&[]), Err(Error::Truncated));
    assert_eq!(decode_varint(&[0xf0]), Err(Error::Truncated));
    assert_eq!(decode_varint(&[0xf4, 0x94]), Err(Error::Truncated));
}

#[test]
fn decode_more_than_ten_bytes_overflows() {
    // The 11th byte would start at shift 67 >= 64 in intdecode(): rejected.
    let mut buf = vec![0xf0];
    buf.extend(std::iter::repeat_n(0x80, 10));
    buf.push(0x00);
    assert_eq!(decode_varint(&buf), Err(Error::Overflow));
}

#[test]
fn round_trip_edges() {
    for v in [
        0,
        1,
        239,
        240,
        241,
        2287,
        2288,
        264_431,
        264_432,
        33_818_863,
        33_818_864,
        u32::MAX as u64,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let bytes = enc(v);
        assert_eq!(decode_varint(&bytes), Ok((v, bytes.len())), "value {v}");
    }
}

#[test]
fn u64_max_takes_ten_bytes() {
    assert_eq!(enc(u64::MAX).len(), 10);
}

#[test]
fn tenth_byte_beyond_u64_overflows() {
    // The encoding of u64::MAX ends with 0x0e at shift 60 (the encoder subtracts 128 per group,
    // as HAProxy does). A larger last byte, or one with bits past bit 63, does not fit.
    let mut bytes = enc(u64::MAX);
    assert_eq!(bytes.last(), Some(&0x0e));
    for last in [0x0f, 0x10, 0x7f] {
        *bytes.last_mut().unwrap() = last;
        assert_eq!(decode_varint(&bytes), Err(Error::Overflow), "last byte {last:#x}");
    }
}
