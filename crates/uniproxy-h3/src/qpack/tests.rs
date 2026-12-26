//! QPACK without a dynamic table: the examples of RFC 9204 Appendix B that need none, the forms
//! that must be refused, the limits, and a round trip of arbitrary fields.

use proptest::prelude::*;

use super::*;
use uniproxy_h2::Fields;

fn decode_ok(block: &[u8]) -> Fields {
    let mut out = Fields::new();
    let limits = Limits {
        max_size: 64 * 1024,
        max_fields: 256,
    };
    decode_section(block, limits, &mut out).expect("valid");
    out
}

fn decode_err(block: &[u8]) -> DecodeError {
    let mut out = Fields::new();
    let limits = Limits {
        max_size: 64 * 1024,
        max_fields: 256,
    };
    decode_section(block, limits, &mut out).expect_err("invalid")
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn appendix_b1_literal_field_line_with_name_reference() {
    // RFC 9204 B.1: Required Insert Count 0, Base 0; literal with static name index 1 (:path).
    let block = hex("0000 510b 2f69 6e64 6578 2e68 746d 6c");
    assert_eq!(
        decode_ok(&block),
        vec![(b":path".to_vec(), b"/index.html".to_vec())]
    );
}

#[test]
fn appendix_b2_and_b4_reference_the_dynamic_table_and_are_refused() {
    // B.2 stream 4: Required Insert Count 2, then post-base indexed fields.
    assert_eq!(decode_err(&hex("0381 10 11")), DecodeError::Decompression);
    // B.4 stream 8: Required Insert Count 4, dynamic and static references.
    assert_eq!(decode_err(&hex("0500 80 c1 81")), DecodeError::Decompression);
}

#[test]
fn a_static_indexed_field_decodes_to_its_entry() {
    // Indexed, static, index 17 (:method GET), then 25 (:status 200).
    let block = [0x00, 0x00, 0xd1, 0xd9];
    assert_eq!(
        decode_ok(&block),
        vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":status".to_vec(), b"200".to_vec()),
        ]
    );
}

#[test]
fn a_nonzero_required_insert_count_is_refused() {
    assert_eq!(decode_err(&[0x01, 0x00, 0xd1]), DecodeError::Decompression);
}

#[test]
fn a_sign_bit_with_no_entries_is_refused() {
    assert_eq!(decode_err(&[0x00, 0x80, 0xd1]), DecodeError::Decompression);
}

#[test]
fn post_base_forms_and_dynamic_indices_are_refused() {
    assert_eq!(decode_err(&[0x00, 0x00, 0x10]), DecodeError::Decompression, "post-base indexed");
    assert_eq!(decode_err(&[0x00, 0x00, 0x00, 0x00]), DecodeError::Decompression, "post-base name");
    assert_eq!(decode_err(&[0x00, 0x00, 0x80]), DecodeError::Decompression, "dynamic indexed");
    assert_eq!(decode_err(&[0x00, 0x00, 0x40, 0x00]), DecodeError::Decompression, "dynamic name ref");
}

#[test]
fn an_index_beyond_the_static_table_is_refused() {
    // Static index 99 does not exist (the table has 0 to 98).
    assert_eq!(decode_err(&[0x00, 0x00, 0xc0 | 63, 36]), DecodeError::Decompression);
}

#[test]
fn a_truncated_string_is_refused() {
    // Literal name of length 5, only 2 bytes follow.
    assert_eq!(decode_err(&[0x00, 0x00, 0x25, b'a', b'b']), DecodeError::Decompression);
}

#[test]
fn a_bad_huffman_string_is_refused() {
    // Huffman-coded literal name of 1 byte: 0xff is not a complete code (all ones past EOS).
    assert_eq!(decode_err(&[0x00, 0x00, 0x28, 0xff]), DecodeError::Decompression);
}

#[test]
fn the_list_size_is_checked_while_decoding() {
    // Two fields of 40 bytes each: name 'a' and value of 7 bytes is 1 + 7 + 32 = 40.
    let mut block = vec![0x00, 0x00];
    for _ in 0..2 {
        block.push(0x20 | 1);
        block.push(b'a');
        block.push(7);
        block.extend_from_slice(b"1234567");
    }
    let mut out = Fields::new();
    let limits = Limits {
        max_size: 79,
        max_fields: 256,
    };
    assert_eq!(decode_section(&block, limits, &mut out), Err(DecodeError::TooLarge));
    assert_eq!(out.len(), 1, "the first field was stored; the second was refused before storage");
}

#[test]
fn the_field_count_is_checked_while_decoding() {
    let block = [0x00, 0x00, 0xd1, 0xd1, 0xd1];
    let mut out = Fields::new();
    let limits = Limits {
        max_size: 1024,
        max_fields: 2,
    };
    assert_eq!(decode_section(&block, limits, &mut out), Err(DecodeError::TooLarge));
    assert_eq!(out.len(), 2);
}

#[test]
fn a_full_static_pair_is_encoded_as_one_byte() {
    let mut out = Vec::new();
    encode::encode_section([(&b":method"[..], &b"GET"[..])], &mut out);
    assert_eq!(out, vec![0x00, 0x00, 0xd1]);
}

#[test]
fn a_static_name_with_a_new_value_is_a_name_reference() {
    let mut out = Vec::new();
    encode::encode_section([(&b":method"[..], &b"PATCH"[..])], &mut out);
    assert_eq!(out[2] & 0xf0, 0x50, "literal with static name reference");
    assert_eq!(decode_ok(&out), vec![(b":method".to_vec(), b"PATCH".to_vec())]);
}

#[test]
fn a_string_is_huffman_coded_only_where_that_is_shorter() {
    let mut out = Vec::new();
    encode::encode_section([(&b"x-a"[..], &b"zzzzzzzzzzzzzzzz"[..])], &mut out);
    // The name is 3 bytes: Huffman would not be shorter, so the H bit is clear.
    assert_eq!(out[2] & 0x08, 0);
    // The value is 16 'z': 5 bits each is 10 bytes, so the H bit is set.
    let value_at = 3 + 1 + 3;
    assert_eq!(out[value_at] & 0x80, 0x80);
    assert!(out.len() < 2 + 1 + 3 + 1 + 16);
}

fn field_strategy() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let name = prop_oneof![
        Just(b":method".to_vec()),
        Just(b":path".to_vec()),
        Just(b"accept".to_vec()),
        Just(b"cache-control".to_vec()),
        "[a-z][a-z0-9-]{0,20}".prop_map(|s| s.into_bytes()),
    ];
    let value = prop_oneof![
        Just(b"GET".to_vec()),
        Just(b"/".to_vec()),
        Just(b"max-age=0".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..200),
    ];
    (name, value)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn encoding_then_decoding_gives_the_same_fields(
        fields in proptest::collection::vec(field_strategy(), 0..30),
    ) {
        let borrowed: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
        let mut block = Vec::new();
        encode::encode_section(borrowed, &mut block);
        let mut out = Fields::new();
        let limits = Limits { max_size: u64::MAX, max_fields: usize::MAX };
        decode_section(&block, limits, &mut out).expect("decodes");
        prop_assert_eq!(out, fields);
    }

    #[test]
    fn random_bytes_never_panic_and_stay_within_the_limits(
        block in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut out = Fields::new();
        let limits = Limits { max_size: 4096, max_fields: 16 };
        let _ = decode_section(&block, limits, &mut out);
        let size: u64 = out.iter().map(|(n, v)| (n.len() + v.len() + 32) as u64).sum();
        prop_assert!(size <= 4096);
        prop_assert!(out.len() <= 16);
    }
}

/// RFC 9204 section 7.1.3: who passes them on may not put them into a table either.
#[test]
fn secrets_say_that_they_must_not_be_indexed() {
    let line = |name: &[u8], value: &[u8]| {
        let mut out = Vec::new();
        encode_section([(name, value)], &mut out);
        assert_eq!(decode_ok(&out), vec![(name.to_vec(), value.to_vec())]);
        out[2]
    };
    for name in [&b"cookie"[..], b"set-cookie", b"authorization"] {
        assert_eq!(line(name, b"secret") & 0xf0, 0x70, "a literal with the name from the table");
    }
    assert_eq!(line(b"proxy-authorization", b"secret") & 0xf0, 0x30, "a literal with its own name");
    assert_eq!(line(b":path", b"/one") & 0xf0, 0x50);
    assert_eq!(line(b"x-own", b"1") & 0xf0, 0x20);
}
