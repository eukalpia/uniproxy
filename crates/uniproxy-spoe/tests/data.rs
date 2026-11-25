//! Typed data (SPOE.txt 3.1): type nibble in the low 4 bits, flags in the high 4 bits.

use std::net::{Ipv4Addr, Ipv6Addr};
use uniproxy_spoe::{Data, Error, decode_varint, encode_varint};

fn enc(d: &Data) -> Vec<u8> {
    let mut out = Vec::new();
    d.encode(&mut out);
    out
}

fn dec(bytes: &[u8]) -> Result<(Data, usize), Error> {
    uniproxy_spoe::decode_data(bytes)
}

fn every_kind() -> Vec<Data> {
    vec![
        Data::Null,
        Data::Bool(true),
        Data::Bool(false),
        Data::Int32(0),
        Data::Int32(-1),
        Data::Int32(i32::MIN),
        Data::Int32(i32::MAX),
        Data::Uint32(0),
        Data::Uint32(239),
        Data::Uint32(240),
        Data::Uint32(u32::MAX),
        Data::Int64(0),
        Data::Int64(-1),
        Data::Int64(i64::MIN),
        Data::Int64(i64::MAX),
        Data::Uint64(0),
        Data::Uint64(u64::MAX),
        Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        Data::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        Data::String(Vec::new()),
        Data::String(b"hello".to_vec()),
        Data::String(vec![0xFF, 0x00, 0x80]),
        Data::Binary(Vec::new()),
        Data::Binary(vec![0, 1, 2, 254, 255]),
    ]
}

#[test]
fn every_kind_round_trips() {
    for d in every_kind() {
        let bytes = enc(&d);
        assert_eq!(
            dec(&bytes),
            Ok((d.clone(), bytes.len())),
            "{d:?} as {bytes:02x?}"
        );
    }
}

#[test]
fn null_is_a_single_zero_byte() {
    assert_eq!(enc(&Data::Null), [0x00]);
}

#[test]
fn bool_uses_the_first_flag_bit() {
    // type 1, flags nibble 0x10 (bit 0 of FLAGS set) means true.
    assert_eq!(enc(&Data::Bool(true)), [0x11]);
    assert_eq!(enc(&Data::Bool(false)), [0x01]);
    assert_eq!(dec(&[0x11]), Ok((Data::Bool(true), 1)));
    assert_eq!(dec(&[0x01]), Ok((Data::Bool(false), 1)));
    // Only the first flag bit matters: any flags value with bit 0 set is true.
    assert_eq!(dec(&[0x31]), Ok((Data::Bool(true), 1)));
    assert_eq!(dec(&[0x21]), Ok((Data::Bool(false), 1)));
}

#[test]
fn integers_are_varints() {
    assert_eq!(enc(&Data::Uint32(42)), [0x03, 0x2A]);
    assert_eq!(enc(&Data::Uint64(240)), [0x05, 0xF0, 0x00]);
    assert_eq!(enc(&Data::Int64(2288)), [0x04, 0xF0, 0x80, 0x00]);
    // Negative values are sent as their 64-bit two's complement, as HAProxy does.
    assert_eq!(
        enc(&Data::Int32(-1)),
        [
            0x02, 0xFF, 0xF0, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0x0E
        ]
    );
    assert_eq!(
        dec(&[
            0x02, 0xFF, 0xF0, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0x0E
        ]),
        Ok((Data::Int32(-1), 11))
    );
}

#[test]
fn addresses_are_raw_octets() {
    assert_eq!(
        enc(&Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
        [0x06, 0xC0, 0x00, 0x02, 0x01]
    );
    let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut expect = vec![0x07];
    expect.extend(v6.octets());
    assert_eq!(enc(&Data::Ipv6(v6)), expect);
}

#[test]
fn strings_and_binaries_are_length_prefixed() {
    assert_eq!(
        enc(&Data::String(b"hello".to_vec())),
        [0x08, 0x05, b'h', b'e', b'l', b'l', b'o']
    );
    assert_eq!(
        enc(&Data::Binary(vec![0x00, 0xFF, 0x01])),
        [0x09, 0x03, 0x00, 0xFF, 0x01]
    );
    assert_eq!(enc(&Data::String(Vec::new())), [0x08, 0x00]);
}

#[test]
fn reserved_type_ids_are_rejected() {
    for t in 10u8..=15 {
        assert!(matches!(dec(&[t]), Err(Error::Malformed(_))), "type {t}");
        assert!(
            matches!(dec(&[t | 0x10]), Err(Error::Malformed(_))),
            "type {t} with flags"
        );
    }
}

#[test]
fn empty_input_is_truncated() {
    assert_eq!(dec(&[]), Err(Error::Truncated));
}

#[test]
fn truncated_fixed_width_values_are_rejected() {
    assert_eq!(dec(&[0x06, 0xC0, 0x00, 0x02]), Err(Error::Truncated));
    assert_eq!(dec(&[0x07, 0x20, 0x01]), Err(Error::Truncated));
}

#[test]
fn string_length_past_the_end_is_truncated() {
    assert_eq!(dec(&[0x08, 0x05, b'h', b'i']), Err(Error::Truncated));
    // A length far beyond the input must not allocate or panic.
    let mut bytes = vec![0x09];
    encode_varint(1 << 40, &mut bytes);
    assert_eq!(dec(&bytes), Err(Error::Truncated));
}

#[test]
fn uint32_above_u32_max_is_rejected() {
    let mut bytes = vec![0x03];
    encode_varint(1 << 32, &mut bytes);
    assert!(matches!(dec(&bytes), Err(Error::Malformed(_))));
}

#[test]
fn int32_outside_i32_range_is_rejected() {
    let mut bytes = vec![0x02];
    encode_varint(1 << 31, &mut bytes);
    assert!(matches!(dec(&bytes), Err(Error::Malformed(_))));
    // -2^31 - 1 as two's complement: rejected too.
    let mut bytes = vec![0x02];
    encode_varint(((-(1i64 << 31)) - 1) as u64, &mut bytes);
    assert!(matches!(dec(&bytes), Err(Error::Malformed(_))));
}

#[test]
fn varint_helpers_agree_with_the_data_layer() {
    let mut bytes = vec![0x03];
    encode_varint(16384, &mut bytes);
    assert_eq!(decode_varint(&bytes[1..]), Ok((16384, 3)));
}
