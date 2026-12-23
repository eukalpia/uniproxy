//! Algorithm names, level ranges, policy defaults and media-type matching.

use crate::common;

use common::ALL_ALGOS;
use uniproxy_compress::{Algo, Policy};

#[test]
fn tokens_are_the_rfc_names() {
    assert_eq!(Algo::Gzip.token(), "gzip");
    assert_eq!(Algo::Deflate.token(), "deflate");
    assert_eq!(Algo::Brotli.token(), "br");
}

#[test]
fn matches_coding_is_case_insensitive_and_accepts_gzip_alias() {
    assert!(Algo::Gzip.matches_coding(b"gzip"));
    assert!(Algo::Gzip.matches_coding(b"GZip"));
    assert!(Algo::Gzip.matches_coding(b"x-gzip"));
    assert!(!Algo::Gzip.matches_coding(b"deflate"));
    assert!(Algo::Deflate.matches_coding(b"DEFLATE"));
    assert!(!Algo::Deflate.matches_coding(b"gzip"));
    assert!(Algo::Brotli.matches_coding(b"br"));
    assert!(Algo::Brotli.matches_coding(b"BR"));
    assert!(!Algo::Brotli.matches_coding(b"b"));
    assert!(!Algo::Brotli.matches_coding(b"brotli"));
    assert!(!Algo::Brotli.matches_coding(b"*"));
}

#[test]
fn clamp_keeps_levels_inside_the_range() {
    for algo in ALL_ALGOS {
        let range = algo.level_range();
        assert!(range.contains(&algo.default_level()), "{algo:?} default");
        assert_eq!(algo.clamp_level(0), *range.start(), "{algo:?} low");
        assert_eq!(algo.clamp_level(u32::MAX), *range.end(), "{algo:?} high");
        for level in *range.start()..=*range.end() {
            assert_eq!(algo.clamp_level(level), level);
        }
    }
}

#[test]
fn zlib_family_range_is_fast_levels() {
    assert_eq!(Algo::Gzip.level_range(), 1..=6);
    assert_eq!(Algo::Deflate.level_range(), 1..=6);
}

#[test]
fn policy_defaults() {
    let p = Policy::default();
    assert_eq!(p.algorithms, vec![Algo::Brotli, Algo::Gzip]);
    assert!(p.content_types.is_empty());
    assert_eq!(p.min_size, 1024);
    assert_eq!(p.level, None);
    assert!(!p.offload);
    assert!(!p.compress_event_stream);
}

#[test]
fn default_media_types() {
    let p = Policy::default();
    for ok in [
        &b"text/html"[..],
        b"text/plain",
        b"text/anything-else",
        b"application/json",
        b"application/javascript",
        b"application/xml",
        b"application/wasm",
        b"image/svg+xml",
        b"TEXT/CSS; charset=utf-8",
    ] {
        assert!(
            p.content_type_allowed(ok),
            "{:?}",
            String::from_utf8_lossy(ok)
        );
    }
    for no in [
        &b"image/png"[..],
        b"application/octet-stream",
        b"application/pdf",
        b"application/zip",
        b"text/event-stream",
        b"",
        b"/",
        b"text",
        b"text/\xff",
    ] {
        assert!(
            !p.content_type_allowed(no),
            "{:?}",
            String::from_utf8_lossy(no)
        );
    }
}
