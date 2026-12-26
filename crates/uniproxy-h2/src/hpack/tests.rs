use super::*;
use super::{huffman, integer, table::DynamicTable};

type Fields = Vec<(Vec<u8>, Vec<u8>, bool)>;

fn limits() -> DecodeLimits {
    DecodeLimits {
        max_header_list_size: 1 << 20,
        max_header_size: 1 << 20,
        max_headers: 1000,
    }
}

fn decode_block(d: &mut Decoder, block: &[u8], lim: &DecodeLimits) -> Result<Fields, HpackError> {
    let mut out = Fields::new();
    d.decode(block, lim, &mut |n: &[u8], v: &[u8], s: bool| {
        out.push((n.to_vec(), v.to_vec(), s))
    })?;
    Ok(out)
}

fn s(n: &str, v: &str, sensitive: bool) -> (Vec<u8>, Vec<u8>, bool) {
    (n.as_bytes().to_vec(), v.as_bytes().to_vec(), sensitive)
}

// ---- integers (RFC 7541 C.1) -----------------------------------------------

#[test]
fn integer_examples_from_appendix_c1() {
    let mut out = Vec::new();
    integer::encode_int(&mut out, 0, 5, 10);
    assert_eq!(out, [0x0a]);

    out.clear();
    integer::encode_int(&mut out, 0, 5, 1337);
    assert_eq!(out, [0x1f, 0x9a, 0x0a]);

    out.clear();
    integer::encode_int(&mut out, 0, 8, 42);
    assert_eq!(out, [0x2a]);

    let mut pos = 0;
    assert_eq!(
        integer::decode_int(&[0x1f, 0x9a, 0x0a], &mut pos, 5),
        Ok(1337)
    );
    assert_eq!(pos, 3);
}

#[test]
fn integer_high_bits_are_preserved_on_encode() {
    let mut out = Vec::new();
    integer::encode_int(&mut out, 0x80, 7, 2);
    assert_eq!(out, [0x82]);
}

#[test]
fn integer_max_u32_round_trips_and_overflow_is_rejected() {
    let mut out = Vec::new();
    integer::encode_int(&mut out, 0, 7, u32::MAX as usize);
    let mut pos = 0;
    assert_eq!(
        integer::decode_int(&out, &mut pos, 7),
        Ok(u32::MAX as usize)
    );

    // 2^32 needs one more bit than a u32 holds.
    let over = [0x7f, 0x80, 0x80, 0x80, 0x80, 0x10];
    assert_eq!(
        integer::decode_int(&over, &mut 0, 7),
        Err(HpackError::IntegerOverflow)
    );
    // A sixth continuation byte is always too many.
    let six = [0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(
        integer::decode_int(&six, &mut 0, 7),
        Err(HpackError::IntegerOverflow)
    );
}

#[test]
fn integer_zero_continuation_bytes_within_five_bytes_are_accepted() {
    // prefix 5, value 31 + 0 with three zero-payload continuation bytes
    let buf = [0x1f, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(integer::decode_int(&buf, &mut 0, 5), Ok(31));
}

#[test]
fn integer_truncated_is_reported() {
    assert_eq!(
        integer::decode_int(&[0x1f, 0x80], &mut 0, 5),
        Err(HpackError::Truncated)
    );
    assert_eq!(
        integer::decode_int(&[], &mut 0, 5),
        Err(HpackError::Truncated)
    );
}

// ---- Huffman (RFC 7541 C.4 strings, Appendix B) ----------------------------

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn huffman_known_strings_encode_exactly() {
    let mut out = Vec::new();
    huffman::encode(b"www.example.com", &mut out);
    assert_eq!(out, hex("f1e3c2e5f23a6ba0ab90f4ff"));
    assert_eq!(huffman::encoded_len(b"www.example.com"), 12);

    out.clear();
    huffman::encode(b"no-cache", &mut out);
    assert_eq!(out, hex("a8eb10649cbf"));

    out.clear();
    huffman::encode(b"custom-key", &mut out);
    assert_eq!(out, hex("25a849e95ba97d7f"));

    out.clear();
    huffman::encode(b"custom-value", &mut out);
    assert_eq!(out, hex("25a849e95bb8e8b4bf"));
}

#[test]
fn huffman_decodes_known_strings() {
    let mut out = Vec::new();
    huffman::decode(&hex("f1e3c2e5f23a6ba0ab90f4ff"), &mut out, 100).unwrap();
    assert_eq!(out, b"www.example.com");
}

#[test]
fn huffman_round_trips_all_byte_values() {
    let all: Vec<u8> = (0..=255).collect();
    let mut enc = Vec::new();
    huffman::encode(&all, &mut enc);
    let mut dec = Vec::new();
    huffman::decode(&enc, &mut dec, 256).unwrap();
    assert_eq!(dec, all);
}

#[test]
fn huffman_empty_string_is_empty() {
    let mut out = Vec::new();
    huffman::decode(&[], &mut out, 0).unwrap();
    assert!(out.is_empty());
    assert_eq!(huffman::encoded_len(&[]), 0);
}

#[test]
fn huffman_padding_must_be_all_ones_and_at_most_seven_bits() {
    // 'a' is 00011 (5 bits). Correct padding 111 gives 0x1f.
    let mut out = Vec::new();
    huffman::decode(&[0x1f], &mut out, 10).unwrap();
    assert_eq!(out, b"a");

    // Zero padding is invalid.
    assert_eq!(
        huffman::decode(&[0x18], &mut Vec::new(), 10),
        Err(huffman::DecodeFailure::Invalid)
    );
    // A full octet of padding (8 bits of ones) is invalid.
    assert_eq!(
        huffman::decode(&[0x1f, 0xff], &mut Vec::new(), 10),
        Err(huffman::DecodeFailure::Invalid)
    );
}

#[test]
fn huffman_eos_inside_string_is_invalid() {
    // 30 one-bits form EOS; four 0xff octets contain it.
    assert_eq!(
        huffman::decode(&[0xff, 0xff, 0xff, 0xff], &mut Vec::new(), 10),
        Err(huffman::DecodeFailure::Invalid)
    );
}

#[test]
fn huffman_output_limit_is_enforced_while_decoding() {
    let enc = hex("f1e3c2e5f23a6ba0ab90f4ff"); // 15 output octets
    let mut out = Vec::new();
    assert_eq!(
        huffman::decode(&enc, &mut out, 14),
        Err(huffman::DecodeFailure::TooLarge)
    );
    assert!(out.len() <= 14, "must not materialize past the limit");
    let mut out = Vec::new();
    huffman::decode(&enc, &mut out, 15).unwrap();
}

// ---- dynamic table -----------------------------------------------------------

#[test]
fn table_insert_evicts_oldest_when_full() {
    // Each entry: 10 + 8 + 32 = 50 octets.
    let mut t = DynamicTable::new(100);
    t.insert(b"aaaaaaaaaa", b"11111111");
    t.insert(b"bbbbbbbbbb", b"22222222");
    assert_eq!(t.len(), 2);
    t.insert(b"cccccccccc", b"33333333");
    assert_eq!(t.len(), 2);
    assert_eq!(t.get(0), Some((&b"cccccccccc"[..], &b"33333333"[..])));
    assert_eq!(t.get(1), Some((&b"bbbbbbbbbb"[..], &b"22222222"[..])));
    assert_eq!(t.get(2), None);
}

#[test]
fn table_entry_larger_than_capacity_empties_table() {
    let mut t = DynamicTable::new(60);
    t.insert(b"a", b"b");
    assert_eq!(t.len(), 1);
    t.insert(&[b'x'; 40], &[b'y'; 40]); // 112 octets > 60
    assert_eq!(t.len(), 0);
}

#[test]
fn table_shrink_evicts_and_zero_clears() {
    let mut t = DynamicTable::new(200);
    t.insert(b"aaaaaaaaaa", b"11111111");
    t.insert(b"bbbbbbbbbb", b"22222222");
    t.insert(b"cccccccccc", b"33333333");
    t.set_max_size(100);
    assert_eq!(t.len(), 2);
    t.set_max_size(0);
    assert_eq!(t.len(), 0);
}

#[test]
fn table_recycling_does_not_amplify_heap_capacity() {
    let max_size = 4096;
    let mut t = DynamicTable::new(max_size);
    for k in 0..64 {
        let big_len = max_size - 32 - k * 32;
        t.insert(b"", &vec![b'x'; big_len]);
        for _ in 0..=k {
            t.insert(b"", b"");
        }
    }
    let cap = t.allocated_bytes();
    let limit = max_size * 4 + t.len() * 256;
    assert!(
        cap <= limit,
        "retained capacity {cap} exceeds bounded limit {limit} for max_size {max_size}"
    );
}

#[test]
fn lookup_uses_static_then_dynamic_indices() {
    let mut t = DynamicTable::new(4096);
    t.insert(b"x-test", b"v");
    assert_eq!(table::lookup(&t, 2), Some((&b":method"[..], &b"GET"[..])));
    assert_eq!(
        table::lookup(&t, 61),
        Some((&b"www-authenticate"[..], &b""[..]))
    );
    assert_eq!(table::lookup(&t, 62), Some((&b"x-test"[..], &b"v"[..])));
    assert_eq!(table::lookup(&t, 63), None);
    assert_eq!(table::lookup(&t, 0), None);
}

// ---- decoder ----------------------------------------------------------------

#[test]
fn decoder_index_zero_is_invalid() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode_block(&mut d, &[0x80], &limits()),
        Err(HpackError::InvalidIndex)
    );
}

#[test]
fn decoder_index_beyond_tables_is_invalid() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode_block(&mut d, &[0xfe], &limits()),
        Err(HpackError::InvalidIndex)
    ); // index 126
}

#[test]
fn decoder_indexed_static_field() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode_block(&mut d, &[0x82], &limits()).unwrap(),
        vec![s(":method", "GET", false)]
    );
}

#[test]
fn decoder_size_update_is_allowed_only_at_block_start() {
    let mut d = Decoder::new(4096);
    // 0x20 = size update to 0, then a field: fine.
    assert!(decode_block(&mut d, &[0x20, 0x82], &limits()).is_ok());
    // size update after a field: error.
    assert_eq!(
        decode_block(&mut d, &[0x82, 0x20], &limits()),
        Err(HpackError::SizeUpdateNotAtStart)
    );
}

#[test]
fn decoder_size_update_is_bounded_by_local_limit() {
    let mut d = Decoder::new(256);
    assert!(decode_block(&mut d, &[0x3f, 0xe1, 0x01], &limits()).is_ok()); // 256
    assert_eq!(
        decode_block(&mut d, &[0x3f, 0xe2, 0x01], &limits()),
        Err(HpackError::SizeUpdateTooLarge)
    ); // 257
    d.set_table_size_limit(0);
    assert_eq!(
        decode_block(&mut d, &[0x21], &limits()),
        Err(HpackError::SizeUpdateTooLarge)
    );
}

#[test]
fn decoder_incremental_literal_is_inserted_and_sensitive_is_not() {
    let mut d = Decoder::new(4096);
    // literal with incremental indexing, new name "a", value "b"
    let f = decode_block(&mut d, &[0x40, 0x01, b'a', 0x01, b'b'], &limits()).unwrap();
    assert_eq!(f, vec![s("a", "b", false)]);
    // dynamic index 62 is now a:b
    assert_eq!(
        decode_block(&mut d, &[0xbe], &limits()).unwrap(),
        vec![s("a", "b", false)]
    );

    // never-indexed: sensitive flag set, not inserted
    let f = decode_block(&mut d, &[0x10, 0x01, b'c', 0x01, b'd'], &limits()).unwrap();
    assert_eq!(f, vec![s("c", "d", true)]);
    assert_eq!(
        decode_block(&mut d, &[0xbe], &limits()).unwrap(),
        vec![s("a", "b", false)]
    );
    assert_eq!(
        decode_block(&mut d, &[0xbf], &limits()),
        Err(HpackError::InvalidIndex)
    );
}

#[test]
fn decoder_without_indexing_does_not_insert() {
    let mut d = Decoder::new(4096);
    decode_block(&mut d, &[0x00, 0x01, b'a', 0x01, b'b'], &limits()).unwrap();
    assert_eq!(
        decode_block(&mut d, &[0xbe], &limits()),
        Err(HpackError::InvalidIndex)
    );
}

#[test]
fn decoder_literal_name_from_index_uses_static_name() {
    let mut d = Decoder::new(4096);
    // literal without indexing, name index 24 (cache-control), value "x"
    assert_eq!(
        decode_block(&mut d, &[0x0f, 0x09, 0x01, b'x'], &limits()).unwrap(),
        vec![s("cache-control", "x", false)]
    );
}

#[test]
fn decoder_truncated_string_is_reported() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode_block(&mut d, &[0x40, 0x05, b'a'], &limits()),
        Err(HpackError::Truncated)
    );
    assert_eq!(
        decode_block(&mut d, &[0x40], &limits()),
        Err(HpackError::Truncated)
    );
}

#[test]
fn decoder_invalid_huffman_string_is_reported() {
    let mut d = Decoder::new(4096);
    // Huffman flag, one octet 0x18 (zero padding)
    assert_eq!(
        decode_block(&mut d, &[0x40, 0x81, 0x18, 0x01, b'b'], &limits()),
        Err(HpackError::InvalidHuffman)
    );
}

#[test]
fn decoder_empty_name_is_passed_through_for_validation_layer() {
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode_block(&mut d, &[0x00, 0x00, 0x00], &limits()).unwrap(),
        vec![s("", "", false)]
    );
}

#[test]
fn decoder_enforces_max_headers() {
    let mut d = Decoder::new(4096);
    let lim = DecodeLimits {
        max_headers: 2,
        ..limits()
    };
    let mut seen = 0;
    let r = d.decode(&[0x82, 0x84, 0x86], &lim, &mut |_, _, _| seen += 1);
    assert_eq!(r, Err(HpackError::TooManyHeaders));
    assert_eq!(seen, 2);
}

#[test]
fn decoder_field_size_boundary_is_exact() {
    // ":method: GET" is 7 + 3 + 32 = 42 units.
    let mut d = Decoder::new(4096);
    let exact = DecodeLimits {
        max_header_size: 42,
        max_header_list_size: 42,
        max_headers: 10,
    };
    assert!(decode_block(&mut d, &[0x82], &exact).is_ok());
    let short = DecodeLimits {
        max_header_size: 41,
        max_header_list_size: 1000,
        max_headers: 10,
    };
    assert_eq!(
        decode_block(&mut d, &[0x82], &short),
        Err(HpackError::HeaderTooLarge)
    );
}

#[test]
fn decoder_header_list_size_is_cumulative() {
    // two ":method: GET" fields = 84 units
    let mut d = Decoder::new(4096);
    let lim = DecodeLimits {
        max_header_size: 1000,
        max_header_list_size: 83,
        max_headers: 10,
    };
    let mut seen = 0;
    let r = d.decode(&[0x82, 0x82], &lim, &mut |_, _, _| seen += 1);
    assert_eq!(r, Err(HpackError::HeaderListTooLarge));
    assert_eq!(seen, 1, "first field is still emitted, second is refused");
}

#[test]
fn decoder_huffman_literal_is_limited_before_materializing() {
    // literal with incremental indexing, name "a", Huffman value "www.example.com" (15 decoded, 12 encoded)
    let mut block = vec![0x40, 0x01, b'a', 0x8c];
    block.extend_from_slice(&hex("f1e3c2e5f23a6ba0ab90f4ff"));
    let mut d = Decoder::new(4096);
    // units: 1 + 15 + 32 = 48. Limit 47 must refuse.
    let lim = DecodeLimits {
        max_header_size: 47,
        max_header_list_size: 1000,
        max_headers: 10,
    };
    assert_eq!(
        d.decode(&block, &lim, &mut |_, _, _| panic!("must not emit")),
        Err(HpackError::HeaderTooLarge)
    );
    let lim = DecodeLimits {
        max_header_size: 48,
        max_header_list_size: 1000,
        max_headers: 10,
    };
    assert!(d.decode(&block, &lim, &mut |_, _, _| {}).is_ok());
}

// ---- encoder ----------------------------------------------------------------

fn enc_block(e: &mut Encoder, fields: &[(&str, &str, Indexing)]) -> Vec<u8> {
    let mut out = Vec::new();
    e.encode(
        fields
            .iter()
            .map(|(n, v, i)| (n.as_bytes(), v.as_bytes(), *i)),
        &mut out,
    );
    out
}

#[test]
fn encoder_full_static_match_is_indexed() {
    let mut e = Encoder::new(4096);
    assert_eq!(
        enc_block(&mut e, &[(":method", "GET", Indexing::Incremental)]),
        [0x82]
    );
}

#[test]
fn encoder_never_indexed_is_literal_and_not_inserted() {
    let mut e = Encoder::new(4096);
    let out = enc_block(&mut e, &[("password", "secret", Indexing::Never)]);
    assert_eq!(out[0], 0x10);
    let out2 = enc_block(&mut e, &[("password", "secret", Indexing::Never)]);
    assert_eq!(out2[0], 0x10, "never-indexed must not enter the table");
}

#[test]
fn encoder_never_uses_indexed_form_even_for_full_match() {
    let mut e = Encoder::new(4096);
    let out = enc_block(&mut e, &[(":method", "GET", Indexing::Never)]);
    assert_eq!(out[0], 0x10 | 2, "name index 2 in a never-indexed literal");
}

#[test]
fn encoder_without_indexing_does_not_insert() {
    let mut e = Encoder::new(4096);
    let out = enc_block(&mut e, &[("x-a", "1", Indexing::Without)]);
    assert_eq!(out[0], 0x00);
    let out2 = enc_block(&mut e, &[("x-a", "1", Indexing::Without)]);
    assert_eq!(out2[0], 0x00);
}

#[test]
fn encoder_size_update_is_emitted_once_at_block_start() {
    let mut e = Encoder::new(4096);
    e.set_max_table_size(256).unwrap();
    let first = enc_block(&mut e, &[(":method", "GET", Indexing::Incremental)]);
    assert_eq!(first, [0x3f, 0xe1, 0x01, 0x82]); // 256 as a 5-bit prefix integer, then the field
    let second = enc_block(&mut e, &[(":method", "GET", Indexing::Incremental)]);
    assert_eq!(second, [0x82]);
}

#[test]
fn encoder_size_update_above_limit_is_refused() {
    let mut e = Encoder::new(100);
    assert!(e.set_max_table_size(101).is_err());
    e.set_table_size_limit(50);
    assert!(e.set_max_table_size(60).is_err());
}

/// A size that was asked for before the peer has lowered its limit is one that it does not take any more.
#[test]
fn a_size_that_waits_goes_down_with_the_limit() {
    let mut e = Encoder::new(4096);
    e.set_max_table_size(100).unwrap();
    enc_block(&mut e, &[(":method", "GET", Indexing::Incremental)]);
    e.set_max_table_size(1000).unwrap();
    e.set_table_size_limit(200);
    let mut d = Decoder::new(4096);
    d.set_table_size_limit(200);
    let block = enc_block(&mut e, &[("x-a", "1", Indexing::Incremental)]);
    d.decode(&block, &DecodeLimits::default(), &mut |_, _, _| {}).expect("within the limit");
    // One that is within the new limit stays as it is.
    e.set_max_table_size(50).unwrap();
    e.set_table_size_limit(150);
    let block = enc_block(&mut e, &[(":method", "GET", Indexing::Incremental)]);
    assert_eq!(block, [0x3f, 50 - 31, 0x82]);
}

#[test]
fn encoder_huffman_when_not_longer() {
    // Name "cache-control" is static index 24, so only the value is a string literal.
    let mut e = Encoder::new(4096);
    // "307" codes to 3 octets, the same as raw: Huffman is chosen (RFC 7541 C.6.2).
    let out = enc_block(&mut e, &[("cache-control", "307", Indexing::Without)]);
    assert_eq!(out, [0x0f, 0x09, 0x83, 0x64, 0x0e, 0xff]);
    // "a" codes to 1 octet, the same as raw: Huffman is chosen.
    let out = enc_block(&mut e, &[("cache-control", "a", Indexing::Without)]);
    assert_eq!(out, [0x0f, 0x09, 0x81, 0x1f]);
    // NUL codes to 13 bits (2 octets), longer than raw: raw is chosen.
    let out = enc_block(&mut e, &[("cache-control", "\0", Indexing::Without)]);
    assert_eq!(out, [0x0f, 0x09, 0x01, 0x00]);
}

#[test]
fn encoder_decoder_round_trip_with_table_state() {
    let mut e = Encoder::new(4096);
    let mut d = Decoder::new(4096);
    let blocks: [&[(&str, &str, Indexing)]; 3] = [
        &[
            (":method", "GET", Indexing::Incremental),
            ("x-token", "abc", Indexing::Incremental),
        ],
        &[
            (":method", "GET", Indexing::Incremental),
            ("x-token", "abc", Indexing::Incremental),
            ("x-b", "2", Indexing::Without),
        ],
        &[
            ("x-token", "other", Indexing::Incremental),
            ("x-token", "abc", Indexing::Never),
        ],
    ];
    for b in blocks {
        let wire = enc_block(&mut e, b);
        let got = decode_block(&mut d, &wire, &limits()).unwrap();
        let want: Fields = b
            .iter()
            .map(|(n, v, i)| s(n, v, *i == Indexing::Never))
            .collect();
        assert_eq!(got, want);
    }
}

#[test]
fn decoder_error_mapping_is_connection_compression_error() {
    let h2: crate::H2Error = HpackError::Truncated.into();
    assert_eq!(h2.kind, crate::ErrorKind::Connection);
    assert_eq!(h2.code, crate::ErrorCode::COMPRESSION_ERROR);
}
