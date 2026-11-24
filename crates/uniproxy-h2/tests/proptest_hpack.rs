//! Property tests for HPACK: round trips, table agreement, no-panic, and limits.

use proptest::prelude::*;
use uniproxy_h2::hpack::{DecodeLimits, Decoder, ENTRY_OVERHEAD, Encoder, Indexing};

fn indexing() -> impl Strategy<Value = Indexing> {
    prop_oneof![
        Just(Indexing::Incremental),
        Just(Indexing::Without),
        Just(Indexing::Never)
    ]
}

/// A small alphabet makes table hits and name reuse likely.
fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(prop::sample::select(b"abcxyz-:".to_vec()), 1..8),
        proptest::collection::vec(any::<u8>(), 0..24),
        prop::sample::select(vec![
            b":method".to_vec(),
            b"cache-control".to_vec(),
            b"x-token".to_vec(),
            b"GET".to_vec(),
            b"no-cache".to_vec(),
        ]),
    ]
}

fn limits() -> DecodeLimits {
    DecodeLimits {
        max_header_list_size: 1 << 20,
        max_header_size: 1 << 20,
        max_headers: 10_000,
    }
}

type Field = (Vec<u8>, Vec<u8>, Indexing);

proptest! {
    /// Several blocks on one encoder/decoder pair: output matches, and the two
    /// dynamic tables agree after every block, including capacity changes.
    #[test]
    fn encode_decode_round_trip_with_table_agreement(
        huffman in any::<bool>(),
        blocks in proptest::collection::vec(
            (
                proptest::option::of(0usize..=4096),
                proptest::collection::vec((token(), token(), indexing()), 0..20),
            ),
            1..4,
        ),
    ) {
        let mut enc = Encoder::new(4096);
        enc.set_huffman(huffman);
        let mut dec = Decoder::new(4096);
        for (resize, fields) in blocks {
            if let Some(size) = resize {
                enc.set_max_table_size(size).unwrap();
            }
            let fields: Vec<Field> = fields;
            let mut wire = Vec::new();
            enc.encode(fields.iter().map(|(n, v, i)| (n.as_slice(), v.as_slice(), *i)), &mut wire);

            let mut got = Vec::new();
            dec.decode(&wire, &limits(), &mut |n: &[u8], v: &[u8], s: bool| got.push((n.to_vec(), v.to_vec(), s)))
                .map_err(|e| TestCaseError::fail(format!("decode error {e}")))?;
            let want: Vec<(Vec<u8>, Vec<u8>, bool)> = fields.iter().map(|(n, v, i)| (n.clone(), v.clone(), *i == Indexing::Never)).collect();
            prop_assert_eq!(got, want);

            let et: Vec<(Vec<u8>, Vec<u8>)> = enc.dynamic_table_entries().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
            let dt: Vec<(Vec<u8>, Vec<u8>)> = dec.dynamic_table_entries().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
            prop_assert_eq!(et, dt);
            prop_assert_eq!(enc.dynamic_table_size(), dec.dynamic_table_size());
        }
    }

    /// Arbitrary bytes never panic, and every emitted field respects the limits.
    #[test]
    fn arbitrary_blocks_never_panic_and_respect_limits(
        block in proptest::collection::vec(any::<u8>(), 0..512),
        max_list in 0usize..2048,
        max_field in 0usize..1024,
        max_headers in 0usize..16,
    ) {
        let lim = DecodeLimits { max_header_list_size: max_list, max_header_size: max_field, max_headers };
        let mut dec = Decoder::new(4096);
        let mut total = 0usize;
        let mut count = 0usize;
        let mut violated = false;
        let _ = dec.decode(&block, &lim, &mut |n: &[u8], v: &[u8], _s: bool| {
            let unit = n.len() + v.len() + ENTRY_OVERHEAD;
            total += unit;
            count += 1;
            if unit > lim.max_header_size || total > lim.max_header_list_size || count > lim.max_headers {
                violated = true;
            }
        });
        prop_assert!(!violated, "limits exceeded during decode");
    }

    /// Arbitrary bytes after a valid prefix (valid table state) still never panic.
    #[test]
    fn arbitrary_blocks_after_valid_state_never_panic(
        prefix_fields in proptest::collection::vec((token(), token()), 0..8),
        block in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut enc = Encoder::new(4096);
        let mut dec = Decoder::new(4096);
        let mut wire = Vec::new();
        enc.encode(prefix_fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice(), Indexing::Incremental)), &mut wire);
        dec.decode(&wire, &limits(), &mut |_, _, _| {}).unwrap();
        let _ = dec.decode(&block, &limits(), &mut |_, _, _| {});
    }
}
