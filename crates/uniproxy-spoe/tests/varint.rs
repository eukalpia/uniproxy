//! Varint vectors for the peers encoding used by SPOP (SPOE.txt 3.1). The expected bytes were
//! computed with an independent script that follows `decode_varint` in
//! `reference/haproxy/include/haproxy/intops.h`, and the documented range boundaries.

use uniproxy_spoe::{Error, decode_varint, encode_varint};

fn enc(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(v, &mut out);
    out
}

#[test]
fn encodes_documented_range_boundaries() {
    // 1 byte for X < 240.
    assert_eq!(enc(0), [0x00]);
    assert_eq!(enc(1), [0x01]);
    assert_eq!(enc(239), [0xEF]);
    // 2 bytes for 240 <= X < 2288: [1111 XXXX] [0XXX XXXX].
    assert_eq!(enc(240), [0xF0, 0x00]);
    assert_eq!(enc(241), [0xF1, 0x00]);
    assert_eq!(enc(2287), [0xFF, 0x7F]);
    // 3 bytes for 2288 <= X < 264432.
    assert_eq!(enc(2288), [0xF0, 0x80, 0x00]);
    assert_eq!(enc(264431), [0xFF, 0xFF, 0x7F]);
    // 4 bytes for 264432 <= X < 33818864.
    assert_eq!(enc(264432), [0xF0, 0x80, 0x80, 0x00]);
    assert_eq!(enc(33818863), [0xFF, 0xFF, 0xFF, 0x7F]);
    // 5 bytes from 33818864.
    assert_eq!(enc(33818864), [0xF0, 0x80, 0x80, 0x80, 0x00]);
    // Values used by HAProxy frames.
    assert_eq!(enc(16384), [0xF0, 0xF1, 0x06]);
    assert_eq!(enc(4096), [0xF0, 0xF1, 0x00]);
    assert_eq!(enc(20000), [0xF0, 0xD3, 0x08]);
    assert_eq!(enc(42), [0x2A]);
}

#[test]
fn encodes_64_bit_extremes() {
    assert_eq!(enc(1 << 31), [0xF0, 0xF1, 0xFE, 0xFE, 0x3E]);
    assert_eq!(enc(1 << 32), [0xF0, 0xF1, 0xFE, 0xFE, 0x7E]);
    assert_eq!(
        enc(1 << 63),
        [0xF0, 0xF1, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0x06]
    );
    // u64::MAX takes the maximum of ten bytes.
    assert_eq!(
        enc(u64::MAX),
        [0xFF, 0xF0, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0x0E]
    );
}

#[test]
fn decodes_vectors_and_reports_consumed_bytes() {
    let cases: &[(&[u8], u64)] = &[
        (&[0x00], 0),
        (&[0xEF], 239),
        (&[0xF0, 0x00], 240),
        (&[0xFF, 0x7F], 2287),
        (&[0xF0, 0x80, 0x00], 2288),
        (&[0xFF, 0xFF, 0x7F], 264431),
        (&[0xF0, 0x80, 0x80, 0x00], 264432),
        (&[0xF0, 0xF1, 0x06], 16384),
        (&[0xF0, 0x80, 0x80, 0x80, 0x00], 33818864),
        (&[0xFF, 0xF0, 0xFE, 0xFE, 0x7E], 4294967295),
        (
            &[0xFF, 0xF0, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0x0E],
            u64::MAX,
        ),
    ];
    for (bytes, value) in cases {
        assert_eq!(
            decode_varint(bytes),
            Ok((*value, bytes.len())),
            "{bytes:02x?}"
        );
        // Trailing bytes after the varint are not consumed.
        let mut with_tail = bytes.to_vec();
        with_tail.push(0x55);
        assert_eq!(decode_varint(&with_tail), Ok((*value, bytes.len())));
    }
}

#[test]
fn round_trips_boundaries_and_powers_of_two() {
    let mut values = vec![
        0, 1, 239, 240, 241, 2287, 2288, 264431, 264432, 33818863, 33818864,
    ];
    for shift in 0..64 {
        values.push(1u64 << shift);
        values.push((1u64 << shift).wrapping_sub(1));
        values.push((1u64 << shift).wrapping_add(1));
    }
    values.push(u64::MAX);
    for v in values {
        let bytes = enc(v);
        assert_eq!(decode_varint(&bytes), Ok((v, bytes.len())), "value {v}");
    }
}

#[test]
fn empty_input_is_truncated() {
    assert_eq!(decode_varint(&[]), Err(Error::Truncated));
}

#[test]
fn continuation_without_final_byte_is_truncated() {
    assert_eq!(decode_varint(&[0xF0]), Err(Error::Truncated));
    assert_eq!(decode_varint(&[0xF0, 0x80]), Err(Error::Truncated));
}

#[test]
fn more_than_ten_bytes_is_rejected() {
    // 1 leading byte, 9 continuation bytes, then a 11th byte: the value would need more than
    // 64 bits.
    let mut bytes = vec![0xF0];
    bytes.extend([0x80; 9]);
    bytes.push(0x00);
    assert!(matches!(decode_varint(&bytes), Err(Error::Malformed(_))));
}

#[test]
fn tenth_byte_above_0xf_overflows_and_is_rejected() {
    // The tenth byte is shifted by 60 bits: only 0x0..=0xF fits in a u64.
    let mut bytes = vec![0xF0];
    bytes.extend([0x80; 8]);
    bytes.push(0x10);
    assert!(matches!(decode_varint(&bytes), Err(Error::Malformed(_))));
}
