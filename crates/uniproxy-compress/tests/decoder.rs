//! The decoder: what was encoded comes back, however it is cut; what is broken is an error; and no step
//! gives more than its measure.

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::GzBuilder;
use proptest::prelude::*;
use std::io::Write;
use uniproxy_compress::{Algo, DecodeError, Decoder, STEP};

/// Decodes `body` in pieces of `size`; checks that no step gives too much.
fn decoded(algo: Algo, body: &[u8], size: usize) -> Result<Vec<u8>, DecodeError> {
    let (mut dec, mut all) = (Decoder::new(algo).unwrap(), Vec::new());
    for piece in body.chunks(size) {
        let mut at = 0;
        loop {
            let mut out = Vec::new();
            let step = dec.decode(&piece[at..], &mut out)?;
            assert!(out.len() <= STEP, "{}", out.len());
            assert!(step.used > 0 || !out.is_empty() || !step.more, "a step must get somewhere");
            all.extend_from_slice(&out);
            at += step.used;
            if !step.more && at == piece.len() {
                break;
            }
        }
    }
    dec.finish()?;
    Ok(all)
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn text() -> Vec<u8> {
    (0..20_000).flat_map(|i| format!("line {}\n", i % 977).into_bytes()).collect()
}

proptest! {
    #[test]
    fn what_was_encoded_comes_back(data in proptest::collection::vec(0u8..8, 0..20_000), size in 1usize..5000) {
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
        zlib.write_all(&data).unwrap();
        let mut raw = DeflateEncoder::new(Vec::new(), Compression::default());
        raw.write_all(&data).unwrap();
        prop_assert_eq!(decoded(Algo::Gzip, &gzip(&data), size), Ok(data.clone()));
        prop_assert_eq!(decoded(Algo::Deflate, &zlib.finish().unwrap(), size), Ok(data.clone()));
        prop_assert_eq!(decoded(Algo::Deflate, &raw.finish().unwrap(), size), Ok(data));
    }

    #[test]
    fn garbage_never_panics_and_never_runs_away(body in proptest::collection::vec(any::<u8>(), 0..3000), size in 1usize..500) {
        let _ = decoded(Algo::Gzip, &body, size);
        let _ = decoded(Algo::Deflate, &body, size);
        let _ = decoded(Algo::Gzip, &[&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3][..], &body].concat(), size);
    }
}

#[test]
fn a_little_that_becomes_much_comes_in_measured_steps() {
    let bomb = gzip(&vec![0; 50_000_000]);
    assert!(bomb.len() < 60_000);
    assert_eq!(decoded(Algo::Gzip, &bomb, 16 * 1024).map(|all| all.len()), Ok(50_000_000));
}

#[test]
fn a_header_with_all_its_parts_and_several_members_one_after_the_other() {
    let mut first = GzBuilder::new().filename("a name").comment("a comment").extra(vec![1, 2, 3]).write(Vec::new(), Compression::fast());
    first.write_all(b"one ").unwrap();
    let mut empty_extra = GzBuilder::new().extra(Vec::new()).filename("b").write(Vec::new(), Compression::fast());
    empty_extra.write_all(b"two ").unwrap();
    // With a checksum of the header, which nobody writes.
    let mut third = gzip(b"three");
    third[3] = 2;
    third.splice(10..10, [0xab, 0xcd]);
    let all = [first.finish().unwrap(), empty_extra.finish().unwrap(), third].concat();
    for size in [1, 2, 7, 1000] {
        assert_eq!(decoded(Algo::Gzip, &all, size).as_deref(), Ok(&b"one two three"[..]), "in pieces of {size}");
    }
}

#[test]
fn a_body_that_ends_early_is_cut_and_not_over() {
    let whole = gzip(&text());
    for end in [1, 5, 10, 11, 500, whole.len() - 9, whole.len() - 1] {
        assert_eq!(decoded(Algo::Gzip, &whole[..end], 700), Err(DecodeError::Truncated), "{end}");
    }
    assert_eq!(decoded(Algo::Deflate, &[0x78], 1), Err(DecodeError::Truncated));
    assert_eq!(decoded(Algo::Gzip, b"", 1).as_deref(), Ok(&b""[..]), "no body at all is none");
}

#[test]
fn a_wrong_checksum_or_length_and_anything_behind_the_end_is_an_error() {
    let whole = gzip(&text());
    for from_the_end in [1, 4, 5, 8] {
        let mut broken = whole.clone();
        let at = broken.len() - from_the_end;
        broken[at] ^= 1;
        assert_eq!(decoded(Algo::Gzip, &broken, 4096), Err(DecodeError::Corrupt), "{from_the_end}");
    }
    assert_eq!(decoded(Algo::Gzip, &[&whole[..], b"more"].concat(), 4096), Err(DecodeError::Corrupt));
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    zlib.write_all(b"text").unwrap();
    let zlib = zlib.finish().unwrap();
    assert_eq!(decoded(Algo::Deflate, &[&zlib[..], b"x"].concat(), 4096), Err(DecodeError::Corrupt));
    let mut broken = zlib.clone();
    *broken.last_mut().unwrap() ^= 1;
    assert_eq!(decoded(Algo::Deflate, &broken, 4096), Err(DecodeError::Corrupt));
}

#[test]
fn brotli_is_not_decoded_here() {
    assert!(Decoder::new(Algo::Brotli).is_none());
}

#[test]
fn oversized_gzip_header_text_and_repeated_empty_members_are_refused() {
    // A gzip FNAME or FCOMMENT without a zero terminator must be bounded rather than consuming
    // unlimited bytes with zero decoded output.
    for flag in [8u8, 16u8] {
        let mut bad = vec![0x1f, 0x8b, 8, flag, 0, 0, 0, 0, 0, 3];
        bad.resize(bad.len() + 16 * 1024, b'a');
        assert_eq!(decoded(Algo::Gzip, &bad, 1024), Err(DecodeError::Corrupt), "flag {flag}");
    }
    // Concatenated empty gzip members must not run forever without producing output.
    let empty_member = gzip(b"");
    let many: Vec<u8> = std::iter::repeat_n(&empty_member, 32).flatten().copied().collect();
    assert_eq!(decoded(Algo::Gzip, &many, 64), Err(DecodeError::Corrupt));
}
