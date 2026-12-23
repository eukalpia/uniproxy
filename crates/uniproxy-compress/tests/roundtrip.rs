//! Round-trip: our encoder, then the reference decoders (flate2, brotli), must return the
//! input byte for byte, for every algorithm and level, sizes from empty to 1 MiB, and any
//! chunking of the input with optional flushes in between.

use crate::common;

use common::{ALL_ALGOS, compress_in_chunks, decode, json_body, random_bytes};
use proptest::prelude::*;
use uniproxy_compress::{Algo, Encoder};

const SIZES: [usize; 6] = [0, 1, 1023, 1024, 16 * 1024, 1024 * 1024];

fn levels(algo: Algo) -> Vec<u32> {
    let r = algo.level_range();
    let mut v = vec![*r.start(), algo.default_level(), *r.end()];
    v.dedup();
    v
}

#[test]
fn fixed_sizes_roundtrip_for_every_algo_and_level() {
    for algo in ALL_ALGOS {
        for &size in &SIZES {
            for body in [json_body(size, 7), random_bytes(size, 11)] {
                for level in levels(algo) {
                    let out = compress_in_chunks(algo, level, &body, body.len().max(1));
                    assert_eq!(
                        decode(algo, &out),
                        body,
                        "{algo:?} level {level} size {size}"
                    );
                }
            }
        }
    }
}

#[test]
fn fixed_chunkings_roundtrip() {
    let body = json_body(64 * 1024 + 3, 99);
    for algo in ALL_ALGOS {
        for chunk in [1usize, 2, 7, 511, 4096, 16 * 1024 + 1] {
            let out = compress_in_chunks(algo, algo.default_level(), &body, chunk);
            assert_eq!(decode(algo, &out), body, "{algo:?} chunk {chunk}");
        }
    }
}

#[test]
fn flushes_between_pieces_still_roundtrip() {
    let body = json_body(100_000, 5);
    for algo in ALL_ALGOS {
        let mut enc = Encoder::new(algo, algo.default_level());
        let mut out = Vec::new();
        for (i, piece) in body.chunks(3000).enumerate() {
            enc.encode(piece, &mut out).unwrap();
            if i % 3 == 0 {
                enc.flush(&mut out).unwrap();
            }
        }
        enc.finish(&mut out).unwrap();
        assert_eq!(decode(algo, &out), body, "{algo:?}");
    }
}

fn algo_strategy() -> impl Strategy<Value = Algo> {
    prop_oneof![Just(Algo::Gzip), Just(Algo::Deflate), Just(Algo::Brotli)]
}

/// Splits `body` at the given cut points (sorted, deduplicated, clamped to the body).
fn split_at_cuts<'a>(body: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = cuts.iter().map(|c| c % (body.len() + 1)).collect();
    points.sort_unstable();
    points.dedup();
    let mut pieces = Vec::new();
    let mut prev = 0;
    for p in points {
        pieces.push(&body[prev..p]);
        prev = p;
    }
    pieces.push(&body[prev..]);
    pieces
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn random_bodies_random_chunks_and_flushes_roundtrip(
        algo in algo_strategy(),
        level_pick in 0u32..=1000,
        body in prop::collection::vec(any::<u8>(), 0..=48 * 1024),
        cuts in prop::collection::vec(any::<usize>(), 0..=32),
        flush_mask in any::<u32>(),
    ) {
        let range = algo.level_range();
        let level = *range.start() + level_pick % (range.end() - range.start() + 1);
        let mut enc = Encoder::new(algo, level);
        let mut out = Vec::new();
        for (i, piece) in split_at_cuts(&body, &cuts).into_iter().enumerate() {
            enc.encode(piece, &mut out).unwrap();
            if flush_mask & (1 << (i % 32)) != 0 {
                enc.flush(&mut out).unwrap();
            }
        }
        enc.finish(&mut out).unwrap();
        prop_assert_eq!(decode(algo, &out), body);
    }

    #[test]
    fn json_like_bodies_roundtrip_at_1mib_with_random_chunking(
        algo in algo_strategy(),
        seed in any::<u64>(),
        chunk in 1usize..=64 * 1024,
    ) {
        let body = json_body(1024 * 1024, seed);
        let out = compress_in_chunks(algo, algo.default_level(), &body, chunk);
        prop_assert_eq!(decode(algo, &out), body);
    }
}
