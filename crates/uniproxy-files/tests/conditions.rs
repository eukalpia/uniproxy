//! The preconditions of RFC 9110 13.2.2 and the validators they compare. Each case names the
//! rule it checks; the order of the rules is what the cases of this file prove.

use uniproxy_files::{Asked, answer};

use crate::common::{asked, found, header};

fn status(fields: &[(&[u8], &[u8])]) -> u16 {
    answer(&asked(fields), &found(10, None)).status
}

#[test]
fn the_etag_is_strong_and_varies_with_the_coding() {
    let a = answer(&asked(&[]), &found(10, None));
    // 784111777 in hex, nanos 0, length 10.
    assert_eq!(header(&a.headers, "ETag"), Some("\"2ebc98a1-0-a\""));
    let gz = answer(&asked(&[]), &found(10, Some(uniproxy_files::Coding::Gzip)));
    assert_eq!(header(&gz.headers, "ETag"), Some("\"2ebc98a1-0-a-gzip\""));
    assert_eq!(header(&gz.headers, "Content-Encoding"), Some("gzip"));
    assert_eq!(header(&gz.headers, "Vary"), Some("Accept-Encoding"));
}

#[test]
fn an_ok_has_the_validators_and_the_fixed_headers() {
    let a = answer(&asked(&[]), &found(10, None));
    assert_eq!(a.status, 200);
    assert_eq!(header(&a.headers, "Last-Modified"), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
    assert_eq!(header(&a.headers, "Accept-Ranges"), Some("bytes"));
    assert_eq!(header(&a.headers, "X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(header(&a.headers, "Content-Type"), Some("text/plain; charset=utf-8"));
    assert_eq!(header(&a.headers, "Content-Length"), None);
    assert_eq!(a.len, 10);
}

#[test]
fn if_match_is_strong_and_is_checked_first() {
    // A strong tag that matches: the condition holds, and the rest decides.
    assert_eq!(status(&[(b"if-match", b"\"2ebc98a1-0-a\"")]), 200);
    // A weak tag never matches in If-Match (strong comparison).
    assert_eq!(status(&[(b"if-match", b"W/\"2ebc98a1-0-a\"")]), 412);
    // "*" matches any current representation.
    assert_eq!(status(&[(b"if-match", b"*")]), 200);
    // A list that names other tags, and a list with garbage, do not match: 412.
    assert_eq!(status(&[(b"if-match", b"\"x\", \"y\"")]), 412);
    assert_eq!(status(&[(b"if-match", b"\"2ebc98a1-0-a\", junk")]), 412);
    // Several fields are one list.
    assert_eq!(status(&[(b"if-match", b"\"x\""), (b"if-match", b"\"2ebc98a1-0-a\"")]), 200);
    // If-Match decides: a matching If-None-Match cannot turn a 412 into a 304.
    assert_eq!(
        status(&[(b"if-match", b"\"x\""), (b"if-none-match", b"\"2ebc98a1-0-a\"")]),
        412
    );
}

#[test]
fn if_unmodified_since_only_when_there_is_no_if_match() {
    let date = b"Sun, 06 Nov 1994 08:49:37 GMT";
    assert_eq!(status(&[(b"if-unmodified-since", date)]), 200);
    assert_eq!(status(&[(b"if-unmodified-since", b"Sat, 05 Nov 1994 08:49:37 GMT")]), 412);
    // Ignored when If-Match is there, even if it would fail.
    assert_eq!(
        status(&[(b"if-match", b"*"), (b"if-unmodified-since", b"Sat, 05 Nov 1994 08:49:37 GMT")]),
        200
    );
    // An invalid date is ignored.
    assert_eq!(status(&[(b"if-unmodified-since", b"yesterday")]), 200);
    // Two dates in one field are a list, so the field is ignored.
    assert_eq!(
        status(&[(b"if-unmodified-since", b"Sat, 05 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:37 GMT")]),
        200
    );
}

#[test]
fn if_none_match_is_weak_and_gives_304() {
    assert_eq!(status(&[(b"if-none-match", b"\"2ebc98a1-0-a\"")]), 304);
    assert_eq!(status(&[(b"if-none-match", b"W/\"2ebc98a1-0-a\"")]), 304);
    assert_eq!(status(&[(b"if-none-match", b"*")]), 304);
    assert_eq!(status(&[(b"if-none-match", b"\"x\"")]), 200);
    // Garbage in the list means no match: the request goes on as if it were absent.
    assert_eq!(status(&[(b"if-none-match", b"\"2ebc98a1-0-a\", junk")]), 200);
    assert_eq!(status(&[(b"if-none-match", b"\"x\""), (b"if-none-match", b"\"2ebc98a1-0-a\"")]), 304);
}

#[test]
fn if_modified_since_only_when_there_is_no_if_none_match() {
    assert_eq!(status(&[(b"if-modified-since", b"Sun, 06 Nov 1994 08:49:37 GMT")]), 304);
    assert_eq!(status(&[(b"if-modified-since", b"Mon, 07 Nov 1994 08:49:37 GMT")]), 304);
    assert_eq!(status(&[(b"if-modified-since", b"Sat, 05 Nov 1994 08:49:37 GMT")]), 200);
    // If-None-Match is there: If-Modified-Since is ignored, even when it would say 304.
    assert_eq!(
        status(&[(b"if-none-match", b"\"x\""), (b"if-modified-since", b"Mon, 07 Nov 1994 08:49:37 GMT")]),
        200
    );
    assert_eq!(status(&[(b"if-modified-since", b"nonsense")]), 200);
}

#[test]
fn a_304_has_validators_and_no_representation_headers() {
    let a = answer(
        &asked(&[(b"if-none-match", b"*")]),
        &found(10, Some(uniproxy_files::Coding::Br)),
    );
    assert_eq!(a.status, 304);
    assert!(header(&a.headers, "ETag").is_some());
    assert!(header(&a.headers, "Last-Modified").is_some());
    assert_eq!(header(&a.headers, "Vary"), Some("Accept-Encoding"));
    assert_eq!(header(&a.headers, "Content-Type"), None);
    assert_eq!(header(&a.headers, "Content-Length"), None);
    assert_eq!(a.len, 0);
}

#[test]
fn if_range_with_a_strong_tag_keeps_the_range() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", b"\"2ebc98a1-0-a\"")];
    let a = answer(&asked(fields), &found(10, None));
    assert_eq!(a.status, 206);
    let weak: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", b"W/\"2ebc98a1-0-a\"")];
    assert_eq!(answer(&asked(weak), &found(10, None)).status, 200);
    let other: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", b"\"nope\"")];
    assert_eq!(answer(&asked(other), &found(10, None)).status, 200);
}

#[test]
fn if_range_with_a_date_must_match_exactly() {
    let exact: &[(&[u8], &[u8])] =
        &[(b"range", b"bytes=0-1"), (b"if-range", b"Sun, 06 Nov 1994 08:49:37 GMT")];
    assert_eq!(answer(&asked(exact), &found(10, None)).status, 206);
    // One second earlier or later is not a match, though If-Unmodified-Since would accept it.
    for date in [&b"Sun, 06 Nov 1994 08:49:36 GMT"[..], b"Sun, 06 Nov 1994 08:49:38 GMT"] {
        let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", date)];
        assert_eq!(answer(&asked(fields), &found(10, None)).status, 200);
    }
    let junk: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", b"junk")];
    assert_eq!(answer(&asked(junk), &found(10, None)).status, 200);
}

#[test]
fn a_failed_precondition_beats_a_range() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-match", b"\"x\"")];
    assert_eq!(answer(&asked(fields), &found(10, None)).status, 412);
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-none-match", b"*")];
    assert_eq!(answer(&asked(fields), &found(10, None)).status, 304);
}

#[test]
fn an_asked_value_may_come_in_any_case_and_with_spaces() {
    let fields: &[(&[u8], &[u8])] = &[(b"IF-NONE-MATCH", b"  \"2ebc98a1-0-a\"  ")];
    assert_eq!(answer(&Asked { headers: fields.iter().copied(), head: false }, &found(10, None)).status, 304);
}
