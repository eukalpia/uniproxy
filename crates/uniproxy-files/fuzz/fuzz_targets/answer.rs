#![no_main]

//! The answer for a file: the status, the headers and the body that goes with them. Checked for the
//! length of the body, for every part lying in the file, for a multipart body that parses again to
//! the bytes of the file, and for the preconditions against the entity tag the answer itself gives.

use libfuzzer_sys::fuzz_target;
use uniproxy_files::{Answer, Asked, Coding, Content, Found, Part, answer};
use uniproxy_time::{http_date, parse_http_date};

/// The contents of the file: a byte of it depends on its offset, so a wrong offset shows.
fn file_byte(offset: u64) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(7) % 251) as u8
}

fn header<'a>(answer: &'a Answer, name: &str) -> Option<&'a str> {
    answer.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn body_len(content: &Content) -> u64 {
    match content {
        Content::Nothing => 0,
        Content::Stretch { len, .. } => *len,
        Content::Parts(parts) => parts
            .iter()
            .map(|p| match p {
                Part::Text(t) => t.len() as u64,
                Part::Stretch { len, .. } => *len,
            })
            .sum(),
    }
}

/// Writes the body from its parts, then reads it back as a `multipart/byteranges` body would be read.
fn check_multipart(answer: &Answer, file_len: u64) {
    let content_type = header(answer, "Content-Type").expect("a multipart answer has a Content-Type");
    let boundary = content_type
        .strip_prefix("multipart/byteranges; boundary=")
        .expect("the multipart type names its boundary");
    let Content::Parts(parts) = &answer.content else { unreachable!() };
    let mut body = Vec::new();
    for part in parts {
        match part {
            Part::Text(t) => body.extend_from_slice(t),
            Part::Stretch { from, len } => body.extend((*from..from + len).map(file_byte)),
        }
    }
    assert_eq!(body.len() as u64, answer.len, "Content-Length is not the length of the body");

    let delim = format!("--{boundary}");
    let d = delim.as_bytes();
    assert!(body.starts_with(d), "the body does not start with the boundary");
    let mut pos = d.len();
    let mut parsed = 0;
    loop {
        if body[pos..].starts_with(b"--\r\n") {
            assert_eq!(pos + 4, body.len(), "bytes after the closing boundary");
            break;
        }
        assert!(body[pos..].starts_with(b"\r\n"), "a part does not begin on a new line");
        pos += 2;
        let end = pos + body[pos..].windows(4).position(|w| w == b"\r\n\r\n").expect("a part without a header end");
        let head = std::str::from_utf8(&body[pos..end]).expect("part headers are text");
        let range = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Range: bytes "))
            .expect("a part names its range");
        let (span, total) = range.split_once('/').expect("range has a total");
        let (first, last) = span.split_once('-').expect("range has two positions");
        let (first, last): (u64, u64) = (first.parse().unwrap(), last.parse().unwrap());
        assert_eq!(total.parse::<u64>().unwrap(), file_len, "a part names another file length");
        let start = end + 4;
        let n = (last - first + 1) as usize;
        assert!(start + n <= body.len(), "a part runs past the body");
        let content = &body[start..start + n];
        assert!(content.iter().enumerate().all(|(i, &b)| b == file_byte(first + i as u64)), "a part has other bytes than the file at {first}-{last}");
        pos = start + n;
        assert!(body[pos..].starts_with(b"\r\n"), "a part is not followed by a delimiter");
        pos += 2;
        assert!(body[pos..].starts_with(d), "no boundary after a part");
        pos += d.len();
        parsed += 1;
    }
    assert!(parsed > 0, "a multipart body with no part");
}

/// The invariants of any answer.
fn check(answer: &Answer, file_len: u64, head: bool) {
    assert_eq!(body_len(&answer.content), answer.len, "the length is not that of the body: {answer:?}");
    for (name, value) in &answer.headers {
        assert!(!value.contains(['\r', '\n']), "a header {name} with a line break");
    }
    match (answer.status, &answer.content) {
        (200, Content::Stretch { from: 0, len }) => assert_eq!(*len, file_len),
        (206, Content::Stretch { from, len }) => {
            assert!(*len >= 1 && from + len <= file_len, "a range outside the file");
            assert_eq!(header(answer, "Content-Range"), Some(format!("bytes {from}-{}/{file_len}", from + len - 1).as_str()));
            assert!(!head, "a HEAD got a range");
        }
        (206, Content::Parts(parts)) => {
            assert!(!head, "a HEAD got a multipart body");
            assert!(!parts.is_empty());
            check_multipart(answer, file_len);
        }
        (416, Content::Nothing) => {
            assert_eq!(answer.len, 0);
            assert_eq!(header(answer, "Content-Range"), Some(format!("bytes */{file_len}").as_str()));
        }
        (304 | 412, Content::Nothing) => assert_eq!(answer.len, 0),
        (status, content) => panic!("status {status} with {content:?} for a file of {file_len} bytes"),
    }
}

fn ask<'a>(headers: &'a [(&'a [u8], &'a [u8])], head: bool) -> Asked<'a, impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone> {
    Asked { headers: headers.iter().copied(), head }
}

fuzz_target!(|data: &[u8]| {
    let mut cur = data.iter().copied();
    let mut byte = || cur.next().unwrap_or(0);
    let flags = byte();
    let len = u64::from(u16::from_le_bytes([byte(), byte()]));
    let modified = i64::from(i32::from_le_bytes([byte(), byte(), byte(), byte()]));
    let nanos = u32::from(byte()) * 1000;
    let coding = match byte() % 4 {
        0 => Some(Coding::Gzip),
        1 => Some(Coding::Br),
        _ => None,
    };
    let found = Found {
        len,
        modified,
        nanos,
        content_type: (flags & 2 != 0).then_some("text/plain"),
        coding,
        varies: flags & 4 != 0,
    };
    let head = flags & 8 != 0;

    // The Range field: fuzz bytes, with a `bytes=` prefix when the flag says so.
    let raw_range: Vec<u8> = data.iter().skip(12).copied().collect();
    let mut range = if flags & 1 != 0 { b"bytes=".to_vec() } else { Vec::new() };
    range.extend_from_slice(&raw_range);

    // 1. Whatever the request asks, the answer is consistent.
    let headers: Vec<(&[u8], &[u8])> = vec![(b"range", &range)];
    let first = answer(&ask(&headers, head), &found);
    check(&first, len, head);

    // 2. The plain answer gives the entity tag and the Last-Modified, which the preconditions are
    //    checked against.
    let none: Vec<(&[u8], &[u8])> = Vec::new();
    let plain = answer(&ask(&none, false), &found);
    assert_eq!(plain.status, 200);
    let etag = header(&plain, "ETag").expect("an ETag").to_owned();
    let date = http_date(modified);
    assert_eq!(parse_http_date(date.as_bytes()), Some(modified), "Last-Modified does not read back");

    let check_status = |headers: &[(&[u8], &[u8])], want: u16, what: &str| {
        let got = answer(&ask(headers, false), &found);
        assert_eq!(got.status, want, "{what}: {headers:?}");
    };
    check_status(&[(b"if-none-match", etag.as_bytes())], 304, "the current tag");
    check_status(&[(b"if-none-match", format!("W/{etag}").as_bytes())], 304, "the weak form of the current tag");
    check_status(&[(b"if-none-match", b"*")], 304, "*");
    check_status(&[(b"if-match", etag.as_bytes())], 200, "the current tag in If-Match");
    check_status(&[(b"if-match", b"\"other\"")], 412, "a tag that is not the current one");
    check_status(&[(b"if-modified-since", date.as_bytes())], 304, "Last-Modified as If-Modified-Since");
    check_status(&[(b"if-unmodified-since", date.as_bytes())], 200, "Last-Modified as If-Unmodified-Since");
    check_status(&[(b"if-unmodified-since", http_date(modified.saturating_sub(1)).as_bytes())], 412, "an earlier date in If-Unmodified-Since");

    // 3. If-Range: the current tag or date lets the range through; anything else gets the whole file.
    if len > 0 {
        let one: &[u8] = b"bytes=0-0";
        let ranged = |if_range: &[u8]| {
            let headers: Vec<(&[u8], &[u8])> = vec![(b"range", one), (b"if-range", if_range)];
            answer(&ask(&headers, false), &found)
        };
        let with_tag = ranged(etag.as_bytes());
        // A range of the whole file is the whole file (200).
        let want = if len > 1 { 206 } else { 200 };
        assert_eq!(with_tag.status, want, "a matching If-Range must give the range");
        let with_date = ranged(date.as_bytes());
        assert_eq!(with_date.status, want, "a matching date must give the range");
        assert_eq!(ranged(format!("W/{etag}").as_bytes()).status, 200, "a weak tag must not match in If-Range");
        assert_eq!(ranged(b"\"other\"").status, 200, "another tag must give the whole file");
    }
});
