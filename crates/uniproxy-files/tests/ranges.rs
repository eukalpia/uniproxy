//! The `Range` field: which bytes are sent, the 206 and 416 answers, multipart bodies, and the
//! limits that keep a hostile client from asking for more than the file is worth.

use uniproxy_files::{Coding, Content, Part, answer};

use crate::common::{asked, body, found, header};

const FILE: &[u8] = b"0123456789";

fn range_of(value: &str) -> uniproxy_files::Answer {
    let fields: &[(&[u8], &[u8])] = &[(b"range", value.as_bytes())];
    answer(&asked(fields), &found(10, None))
}

#[test]
fn one_range_is_a_plain_206() {
    let a = range_of("bytes=0-4");
    assert_eq!(a.status, 206);
    assert_eq!(a.len, 5);
    assert_eq!(header(&a.headers, "Content-Range"), Some("bytes 0-4/10"));
    assert_eq!(header(&a.headers, "Content-Type"), Some("text/plain; charset=utf-8"));
    assert_eq!(body(&a.content, FILE), b"01234");
}

#[test]
fn open_and_suffix_ranges() {
    let cases = [
        ("bytes=5-", "bytes 5-9/10", "56789"),
        ("bytes=-3", "bytes 7-9/10", "789"),
        ("bytes=8-100", "bytes 8-9/10", "89"),
    ];
    for (value, content_range, text) in cases {
        let a = range_of(value);
        assert_eq!(a.status, 206, "{value}");
        assert_eq!(header(&a.headers, "Content-Range"), Some(content_range), "{value}");
        assert_eq!(body(&a.content, FILE), text.as_bytes(), "{value}");
        assert_eq!(a.len, text.len() as u64, "{value}");
    }
}

#[test]
fn unsatisfiable_ranges_are_416() {
    for value in ["bytes=10-", "bytes=-0", "bytes=20-30", "bytes=10-10"] {
        let a = range_of(value);
        assert_eq!(a.status, 416, "{value}");
        assert_eq!(header(&a.headers, "Content-Range"), Some("bytes */10"), "{value}");
        assert_eq!(header(&a.headers, "Accept-Ranges"), Some("bytes"), "{value}");
        assert_eq!(a.content, Content::Nothing);
        assert_eq!(a.len, 0);
    }
}

#[test]
fn a_range_covering_the_whole_file_is_a_200() {
    assert_eq!(range_of("bytes=0-").status, 200);
    assert_eq!(range_of("bytes=0-9").status, 200);
    // Two halves that together are the file: the parts add up to the file, so it goes whole.
    assert_eq!(range_of("bytes=0-4,5-9").status, 200);
}

#[test]
fn an_empty_file_has_no_satisfiable_range() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-")];
    let a = answer(&asked(fields), &found(0, None));
    assert_eq!(a.status, 416);
    assert_eq!(header(&a.headers, "Content-Range"), Some("bytes */0"));
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=-5")];
    assert_eq!(answer(&asked(fields), &found(0, None)).status, 416);
}

#[test]
fn malformed_or_other_units_give_the_whole_file() {
    for value in [
        "items=0-1",
        "bytes=a-b",
        "bytes=1-2-3",
        "bytes=",
        "bytes=5-2",
        "bytes=0-1,,x",
        "bytes 0-1",
        "0-1",
        "bytes=+1-2",
        "bytes=,",
    ] {
        let a = range_of(value);
        assert_eq!(a.status, 200, "{value}");
        assert_eq!(a.len, 10, "{value}");
    }
}

#[test]
fn several_range_fields_are_ignored() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"range", b"bytes=2-3")];
    assert_eq!(answer(&asked(fields), &found(10, None)).status, 200);
}

#[test]
fn numbers_that_overflow_are_handled_without_panic() {
    // A first position past any file is unsatisfiable; a last position is cut; a suffix
    // larger than the file is the whole file.
    assert_eq!(range_of("bytes=99999999999999999999999999-").status, 416);
    assert_eq!(range_of("bytes=0-99999999999999999999999999").status, 200);
    assert_eq!(range_of("bytes=-99999999999999999999999999").status, 200);
    assert_eq!(range_of("bytes=1-99999999999999999999999999").len, 9);
}

#[test]
fn overlapping_and_adjacent_ranges_are_joined() {
    let a = range_of("bytes=0-1,1-3,4-5");
    assert_eq!(a.status, 206);
    assert_eq!(header(&a.headers, "Content-Range"), Some("bytes 0-5/10"));
    assert_eq!(a.len, 6);
    assert_eq!(body(&a.content, FILE), b"012345");
}

#[test]
fn unsatisfiable_parts_are_dropped_when_some_are_satisfiable() {
    let a = range_of("bytes=12-20,3-4");
    assert_eq!(a.status, 206);
    assert_eq!(header(&a.headers, "Content-Range"), Some("bytes 3-4/10"));
    assert_eq!(body(&a.content, FILE), b"34");
}

#[test]
fn several_ranges_are_multipart_and_the_length_is_exact() {
    let a = range_of("bytes=0-1,4-5,-2");
    assert_eq!(a.status, 206);
    let ct = header(&a.headers, "Content-Type").expect("content type");
    assert!(ct.starts_with("multipart/byteranges; boundary=uniproxy-"), "{ct}");
    let text = body(&a.content, FILE);
    assert_eq!(a.len, text.len() as u64, "the length is the bytes of the body");
    let text = String::from_utf8_lossy(&text).into_owned();
    assert!(text.contains("Content-Range: bytes 0-1/10\r\n"), "{text}");
    assert!(text.contains("Content-Range: bytes 4-5/10\r\n"), "{text}");
    assert!(text.contains("Content-Range: bytes 8-9/10\r\n"), "{text}");
    assert!(text.contains("\r\n\r\n01\r\n"), "{text}");
    assert!(text.ends_with("--\r\n"), "{text}");
}

#[test]
fn multipart_parts_add_up_to_the_declared_length() {
    let a = range_of("bytes=0-0,2-2,4-4");
    let Content::Parts(parts) = &a.content else {
        panic!("expected parts, got {:?}", a.content);
    };
    let sum: u64 = parts
        .iter()
        .map(|p| match p {
            Part::Text(t) => t.len() as u64,
            Part::Stretch { len, .. } => *len,
        })
        .sum();
    assert_eq!(sum, a.len);
    assert_eq!(body(&a.content, FILE).len() as u64, a.len);
}

#[test]
fn the_boundary_is_the_same_for_the_same_file() {
    let first = range_of("bytes=0-0,2-2");
    let second = range_of("bytes=0-0,2-2");
    let kind = header(&first.headers, "Content-Type").unwrap();
    assert_eq!(Some(kind), header(&second.headers, "Content-Type"));
    // A file could have in it what everybody can know: then its reader would see parts of its making.
    let tag = header(&first.headers, "ETag").unwrap().trim_matches('"');
    assert!(!kind.contains(tag), "{kind}: {tag}");
}

#[test]
fn more_than_sixteen_specs_give_the_whole_file() {
    // Every other byte: 0,2,4,6,8 are inside the file, the rest are not, and all count.
    let specs = |n: usize| {
        (0..n).map(|i| format!("{0}-{0}", 2 * i)).collect::<Vec<_>>().join(",")
    };
    assert_eq!(range_of(&format!("bytes={}", specs(17))).status, 200);
    assert_eq!(range_of(&format!("bytes={}", specs(16))).status, 206);
}

#[test]
fn a_range_with_a_stale_if_range_is_sent_whole() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1"), (b"if-range", b"\"stale\"")];
    let a = answer(&asked(fields), &found(10, Some(Coding::Gzip)));
    assert_eq!(a.status, 200);
    assert_eq!(header(&a.headers, "Content-Encoding"), Some("gzip"));
}

#[test]
fn a_206_has_accept_ranges_and_nosniff() {
    let a = range_of("bytes=0-1");
    assert_eq!(header(&a.headers, "Accept-Ranges"), Some("bytes"));
    assert_eq!(header(&a.headers, "X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(header(&a.headers, "Content-Length"), None);
}

#[test]
fn a_range_is_for_get_alone() {
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=0-1")];
    let a = answer(&uniproxy_files::Asked { headers: fields.iter().copied(), head: true }, &found(10, None));
    assert_eq!((a.status, a.len), (200, 10));
}
