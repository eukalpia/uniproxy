//! Response header edits for a compressed response.

use crate::common;

use common::headers_of;
use uniproxy_compress::{Algo, HeaderEdit, response_header_edits};

fn edits(algo: Algo, pairs: &[(&'static str, &'static str)]) -> Vec<HeaderEdit> {
    let hs = headers_of(pairs);
    response_header_edits(algo, &hs)
}

fn base() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Content-Type", "text/html"),
        ("Content-Length", "4096"),
        ("Cache-Control", "max-age=60"),
    ]
}

#[test]
fn gzip_response_gets_content_encoding_drops_length_and_adds_chunked_and_vary() {
    let got = edits(Algo::Gzip, &base());
    assert_eq!(got.len(), 4, "{got:?}");
    for expected in [
        HeaderEdit::Remove("Content-Length"),
        HeaderEdit::Append("Transfer-Encoding", "chunked"),
        HeaderEdit::Append("Vary", "Accept-Encoding"),
        HeaderEdit::Set("Content-Encoding", b"gzip".to_vec()),
    ] {
        assert!(got.contains(&expected), "missing {expected:?} in {got:?}");
    }
}

#[test]
fn content_encoding_token_per_algorithm() {
    let has_ce = |algo: Algo, token: &[u8]| {
        edits(algo, &base()).contains(&HeaderEdit::Set("Content-Encoding", token.to_vec()))
    };
    assert!(has_ce(Algo::Gzip, b"gzip"));
    assert!(has_ce(Algo::Deflate, b"deflate"));
    assert!(has_ce(Algo::Brotli, b"br"));
}

#[test]
fn strong_etag_becomes_weak() {
    let mut pairs = base();
    pairs.push(("ETag", "\"v1\""));
    let got = edits(Algo::Brotli, &pairs);
    assert!(got.contains(&HeaderEdit::Set("ETag", b"W/\"v1\"".to_vec())));
}

#[test]
fn weak_etag_is_left_alone() {
    let mut pairs = base();
    pairs.push(("ETag", "W/\"v1\""));
    let got = edits(Algo::Brotli, &pairs);
    assert!(!got.iter().any(|e| matches!(e, HeaderEdit::Set("ETag", _))));
}

#[test]
fn no_etag_means_no_etag_edit() {
    let got = edits(Algo::Gzip, &base());
    assert!(!got.iter().any(|e| matches!(e, HeaderEdit::Set("ETag", _))));
}

#[test]
fn vary_accept_encoding_already_present_is_not_duplicated() {
    for vary in [
        "Accept-Encoding",
        "accept-encoding",
        "Origin, Accept-Encoding",
        "Accept-Encoding, Origin",
        "Origin,accept-encoding ,Cookie",
    ] {
        let mut pairs = base();
        pairs.push(("Vary", vary));
        let got = edits(Algo::Gzip, &pairs);
        assert!(
            !got.iter()
                .any(|e| matches!(e, HeaderEdit::Append("Vary", _))),
            "Vary: {vary}"
        );
    }
}

#[test]
fn vary_accept_encoding_in_a_later_line_is_found() {
    let mut pairs = base();
    pairs.push(("Vary", "Origin"));
    pairs.push(("Vary", "Accept-Encoding"));
    let got = edits(Algo::Gzip, &pairs);
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Append("Vary", _)))
    );
}

#[test]
fn vary_without_accept_encoding_gets_an_appended_line() {
    let mut pairs = base();
    pairs.push(("Vary", "Origin"));
    let got = edits(Algo::Gzip, &pairs);
    assert!(got.contains(&HeaderEdit::Append("Vary", "Accept-Encoding")));
}

#[test]
fn vary_star_is_left_alone() {
    let mut pairs = base();
    pairs.push(("Vary", "*"));
    let got = edits(Algo::Gzip, &pairs);
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Append("Vary", _)))
    );
}

#[test]
fn chunked_transfer_encoding_is_not_added_twice() {
    let pairs = vec![
        ("Content-Type", "text/html"),
        ("Transfer-Encoding", "chunked"),
    ];
    let got = edits(Algo::Gzip, &pairs);
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Append("Transfer-Encoding", _)))
    );
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Remove("Content-Length")))
    );
}

#[test]
fn content_length_is_removed_only_when_present() {
    let pairs = vec![
        ("Content-Type", "text/html"),
        ("Transfer-Encoding", "gzip, chunked"),
    ];
    let got = edits(Algo::Gzip, &pairs);
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Remove("Content-Length")))
    );
}

#[test]
fn edits_never_touch_unrelated_headers() {
    let mut pairs = base();
    pairs.push(("Set-Cookie", "a=1"));
    pairs.push(("X-Custom", "v"));
    let got = edits(Algo::Brotli, &pairs);
    for e in &got {
        let name = match e {
            HeaderEdit::Remove(n) | HeaderEdit::Set(n, _) | HeaderEdit::Append(n, _) => *n,
        };
        assert!(
            [
                "Content-Length",
                "Content-Encoding",
                "Transfer-Encoding",
                "Vary",
                "ETag",
                "Accept-Ranges"
            ]
            .contains(&name),
            "unexpected edit on {name}"
        );
    }
}

#[test]
fn accept_ranges_is_removed_because_byte_offsets_change() {
    let mut pairs = base();
    pairs.push(("Accept-Ranges", "bytes"));
    let got = edits(Algo::Gzip, &pairs);
    assert!(
        got.contains(&HeaderEdit::Remove("Accept-Ranges")),
        "{got:?}"
    );

    let got = edits(Algo::Gzip, &base());
    assert!(
        !got.iter()
            .any(|e| matches!(e, HeaderEdit::Remove("Accept-Ranges")))
    );
}

#[test]
fn checksums_of_the_uncoded_body_are_removed() {
    let names = ["Content-MD5", "Content-Digest", "Repr-Digest", "Digest"];
    for (name, written) in names.into_iter().zip(["content-md5", "CONTENT-DIGEST", "Repr-Digest", "digest"]) {
        let mut pairs = base();
        pairs.push((written, "sha-256=:x:"));
        let got = edits(Algo::Gzip, &pairs);
        assert!(got.contains(&HeaderEdit::Remove(name)), "{name}: {got:?}");
    }
    let got = edits(Algo::Gzip, &base());
    assert!(!got.iter().any(|e| matches!(e, HeaderEdit::Remove(n) if names.contains(n))), "{got:?}");
}
