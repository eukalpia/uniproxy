//! The `normalize-uri` normalizers (configuration.txt 4.4, `src/uri_normalizer.c`).
//!
//! Each one takes a request target and gives back the new target. The bytes of the result are
//! bytes of the input, `%` with two hex digits, or `%23`, and a result that holds a byte no
//! request target may hold (a control character, a space, a byte above 0x7e) is refused, so a
//! valid target stays valid. `strict` refuses a `%` that is not followed by two hex digits.
//! Nothing here can panic: every index is checked before it is used.

use super::{join, split};

/// One normalizer and its option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Normalizer {
    /// `fragment-encode`: `#` becomes `%23`.
    FragmentEncode,
    /// `fragment-strip`: the fragment (from the first `#`) is removed.
    FragmentStrip,
    /// `path-merge-slashes`: runs of `/` in the path become one.
    PathMergeSlashes,
    /// `path-strip-dot`: `.` segments of the path are removed.
    PathStripDot,
    /// `path-strip-dotdot [full]`: each `..` takes away the segment before it. With `full`, a
    /// `..` that has nothing before it is dropped too; without, it stays.
    PathStripDotDot { full: bool },
    /// `percent-decode-unreserved [strict]`: `%XX` of an unreserved character becomes that
    /// character.
    PercentDecodeUnreserved { strict: bool },
    /// `percent-to-uppercase [strict]`: the hex digits of `%XX` are uppercased.
    PercentToUppercase { strict: bool },
    /// `query-sort-by-name`: the `&`-separated parameters sorted by name (stable).
    QuerySortByName,
}

/// The target was refused: `strict` met a `%` that is not a percent-encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// Applies `n` to a request target. `*` and targets without a path are returned as they are.
pub fn normalize(url: &[u8], n: Normalizer) -> Result<Vec<u8>, Refused> {
    if url == b"*" {
        return Ok(url.to_vec());
    }
    let parts = split(url);
    let (prefix, path, query) = (parts.prefix, parts.path, parts.query);
    let out = match n {
        Normalizer::PathMergeSlashes => join(prefix, &merge_slashes(path), query),
        Normalizer::PathStripDot => join(prefix, &strip_dot(path), query),
        Normalizer::PathStripDotDot { full } => join(prefix, &strip_dotdot(path, full), query),
        Normalizer::QuerySortByName => match query {
            Some(q) => join(prefix, path, Some(&sort_query(q))),
            None => url.to_vec(),
        },
        // These see the whole target after the scheme and authority: path and query alike.
        _ => {
            let tail = &url[prefix.len()..];
            let new = match n {
                Normalizer::FragmentEncode => fragment_encode(tail),
                Normalizer::FragmentStrip => fragment_strip(tail),
                Normalizer::PercentDecodeUnreserved { strict } => percent_decode(tail, strict)?,
                Normalizer::PercentToUppercase { strict } => percent_upper(tail, strict)?,
                _ => unreachable!("the path and query normalizers are above"),
            };
            [prefix, &new].concat()
        }
    };
    if out.iter().any(|&b| b <= b' ' || b >= 0x7f) {
        return Err(Refused);
    }
    Ok(out)
}

fn merge_slashes(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for &b in path {
        if b == b'/' && out.last() == Some(&b'/') {
            continue;
        }
        out.push(b);
    }
    out
}

/// Drops the `.` segments. A kept segment keeps the `/` after it, except the last one, which
/// is how `/.` becomes `/` and `/a/./a` becomes `/a/a`.
fn strip_dot(path: &[u8]) -> Vec<u8> {
    let segs: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    let last = segs.len() - 1;
    let mut out = Vec::with_capacity(path.len());
    for (i, seg) in segs.iter().enumerate() {
        if *seg != b"." {
            out.extend_from_slice(seg);
            if i != last {
                out.push(b'/');
            }
        }
    }
    out
}

/// Removes each `..` together with the segment before it (`/foo/../bar` becomes `/bar`). A
/// `..` with nothing before it stays, unless `full`: it never removes the leading `/`, so the
/// path never goes above the root.
fn strip_dotdot(path: &[u8], full: bool) -> Vec<u8> {
    let (lead, rest) = match path.split_first() {
        Some((b'/', rest)) => (true, rest),
        _ => (false, path),
    };
    let mut stack: Vec<&[u8]> = Vec::new();
    for seg in rest.split(|&b| b == b'/') {
        if seg == b".." {
            match stack.last() {
                Some(top) if *top != b".." => {
                    stack.pop();
                }
                _ if !full => stack.push(seg),
                _ => {}
            }
        } else {
            stack.push(seg);
        }
    }
    let mut out = Vec::with_capacity(path.len());
    if lead {
        out.push(b'/');
    }
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(seg);
    }
    out
}

/// Sorts the parameters of a query by their names, keeping equal names in order.
fn sort_query(query: &[u8]) -> Vec<u8> {
    let mut params: Vec<&[u8]> = query.split(|&b| b == b'&').collect();
    let name = |p: &[u8]| p.split(|&b| b == b'=').next().unwrap_or_default().to_vec();
    params.sort_by_cached_key(|p| name(p));
    params.join(&b'&')
}

fn fragment_encode(tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tail.len());
    for &b in tail {
        if b == b'#' {
            out.extend_from_slice(b"%23");
        } else {
            out.push(b);
        }
    }
    out
}

fn fragment_strip(tail: &[u8]) -> Vec<u8> {
    tail.split(|&b| b == b'#').next().unwrap_or_default().to_vec()
}

/// The two hex digits after a `%` at `at - 1`, as a byte, if both are there.
fn pct_at(s: &[u8], at: usize) -> Option<u8> {
    let hi = hex_val(*s.get(at)?)?;
    let lo = hex_val(*s.get(at + 1)?)?;
    Some(hi << 4 | lo)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn percent_decode(tail: &[u8], strict: bool) -> Result<Vec<u8>, Refused> {
    let mut out = Vec::with_capacity(tail.len());
    let mut i = 0;
    while i < tail.len() {
        if tail[i] != b'%' {
            out.push(tail[i]);
            i += 1;
        } else if let Some(v) = pct_at(tail, i + 1) {
            // Only an unreserved character is decoded: `%2F` must keep its meaning.
            if is_unreserved(v) {
                out.push(v);
            } else {
                out.extend_from_slice(&tail[i..i + 3]);
            }
            i += 3;
        } else if strict {
            return Err(Refused);
        } else {
            out.push(b'%');
            i += 1;
        }
    }
    Ok(out)
}

fn percent_upper(tail: &[u8], strict: bool) -> Result<Vec<u8>, Refused> {
    let mut out = Vec::with_capacity(tail.len());
    let mut i = 0;
    while i < tail.len() {
        if tail[i] != b'%' {
            out.push(tail[i]);
            i += 1;
        } else if pct_at(tail, i + 1).is_some() {
            out.push(b'%');
            out.push(tail[i + 1].to_ascii_uppercase());
            out.push(tail[i + 2].to_ascii_uppercase());
            i += 3;
        } else if strict {
            return Err(Refused);
        } else {
            out.push(b'%');
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::Normalizer::*;
    use super::*;

    fn run(url: &str, n: Normalizer) -> Option<String> {
        normalize(url.as_bytes(), n).ok().map(|v| String::from_utf8(v).expect("ascii"))
    }

    /// Each row is (target, normalizer, expected result or None for a refusal). The rows of
    /// `normalize_uri.vtc` come first, then the hostile inputs.
    #[test]
    fn table() {
        let cases: &[(&str, Normalizer, Option<&str>)] = &[
            // path-merge-slashes
            ("/foo/bar", PathMergeSlashes, Some("/foo/bar")),
            ("/foo//bar", PathMergeSlashes, Some("/foo/bar")),
            ("/foo///bar", PathMergeSlashes, Some("/foo/bar")),
            ("///foo///bar", PathMergeSlashes, Some("/foo/bar")),
            ("///foo///bar///", PathMergeSlashes, Some("/foo/bar/")),
            ("///", PathMergeSlashes, Some("/")),
            ("/foo?bar=///", PathMergeSlashes, Some("/foo?bar=///")),
            ("//foo?bar=///", PathMergeSlashes, Some("/foo?bar=///")),
            ("*", PathMergeSlashes, Some("*")),
            ("//", PathMergeSlashes, Some("/")),
            // path-strip-dotdot
            ("/foo/bar", PathStripDotDot { full: false }, Some("/foo/bar")),
            ("/foo/..", PathStripDotDot { full: false }, Some("/")),
            ("/foo/../", PathStripDotDot { full: false }, Some("/")),
            ("/foo/bar/../", PathStripDotDot { full: false }, Some("/foo/")),
            ("/foo/../bar", PathStripDotDot { full: false }, Some("/bar")),
            ("/foo/../bar/", PathStripDotDot { full: false }, Some("/bar/")),
            ("/foo/../../bar/", PathStripDotDot { full: false }, Some("/../bar/")),
            ("/foo//../../bar/", PathStripDotDot { full: false }, Some("/bar/")),
            ("/foo/?bar=/foo/../", PathStripDotDot { full: false }, Some("/foo/?bar=/foo/../")),
            ("/foo/../?bar=/foo/../", PathStripDotDot { full: false }, Some("/?bar=/foo/../")),
            ("*", PathStripDotDot { full: false }, Some("*")),
            ("/foo/../bar", PathStripDotDot { full: true }, Some("/bar")),
            ("/foo/..", PathStripDotDot { full: true }, Some("/")),
            ("/foo/../", PathStripDotDot { full: true }, Some("/")),
            ("/foo/bar/../", PathStripDotDot { full: true }, Some("/foo/")),
            ("/foo/../bar/", PathStripDotDot { full: true }, Some("/bar/")),
            ("/foo/../../bar/", PathStripDotDot { full: true }, Some("/bar/")),
            ("/foo//../../bar/", PathStripDotDot { full: true }, Some("/bar/")),
            ("/foo/../?bar=/foo/../", PathStripDotDot { full: true }, Some("/?bar=/foo/../")),
            ("/../bar/", PathStripDotDot { full: true }, Some("/bar/")),
            ("/bar/../../", PathStripDotDot { full: true }, Some("/")),
            ("/bar/../../", PathStripDotDot { full: false }, Some("/../")),
            // query-sort-by-name
            ("/?a=a", QuerySortByName, Some("/?a=a")),
            ("/?a=a&z=z", QuerySortByName, Some("/?a=a&z=z")),
            ("/?z=z&a=a", QuerySortByName, Some("/?a=a&z=z")),
            ("/?a=z&z=a", QuerySortByName, Some("/?a=z&z=a")),
            ("/?z=a&a=z", QuerySortByName, Some("/?a=z&z=a")),
            ("/?c&b&a&z&x&y", QuerySortByName, Some("/?a&b&c&x&y&z")),
            ("/?a=&aa=&aaa=&aaaa=", QuerySortByName, Some("/?a=&aa=&aaa=&aaaa=")),
            ("/?aaaa=&a=&aa=&aaa=", QuerySortByName, Some("/?a=&aa=&aaa=&aaaa=")),
            ("/?a=5&a=3&a=1&a=2&a=4", QuerySortByName, Some("/?a=5&a=3&a=1&a=2&a=4")),
            ("/?a=5&b=3&a=1&a=2&b=4", QuerySortByName, Some("/?a=5&a=1&a=2&b=3&b=4")),
            ("/", QuerySortByName, Some("/")),
            ("/?", QuerySortByName, Some("/?")),
            ("*", QuerySortByName, Some("*")),
            ("/?&&a=", QuerySortByName, Some("/?&&a=")),
            ("/?b=1&&a=2&", QuerySortByName, Some("/?&&a=2&b=1")),
            // percent-to-uppercase
            ("/a?a=a", PercentToUppercase { strict: false }, Some("/a?a=a")),
            ("/%aa?a=%aa", PercentToUppercase { strict: false }, Some("/%AA?a=%AA")),
            ("/%zz?a=%zz", PercentToUppercase { strict: false }, Some("/%zz?a=%zz")),
            ("/%aa?a=%aa", PercentToUppercase { strict: true }, Some("/%AA?a=%AA")),
            ("/%zz?a=%zz", PercentToUppercase { strict: true }, None),
            ("*", PercentToUppercase { strict: true }, Some("*")),
            // path-strip-dot
            ("/", PathStripDot, Some("/")),
            ("/a/b", PathStripDot, Some("/a/b")),
            ("/.", PathStripDot, Some("/")),
            ("/./", PathStripDot, Some("/")),
            ("/a/.", PathStripDot, Some("/a/")),
            ("/a.", PathStripDot, Some("/a.")),
            ("/.a", PathStripDot, Some("/.a")),
            ("/a/./", PathStripDot, Some("/a/")),
            ("/a/./a", PathStripDot, Some("/a/a")),
            ("/a/../", PathStripDot, Some("/a/../")),
            ("/a/../a", PathStripDot, Some("/a/../a")),
            ("/?a=/./", PathStripDot, Some("/?a=/./")),
            // percent-decode-unreserved
            ("/a?a=a", PercentDecodeUnreserved { strict: false }, Some("/a?a=a")),
            ("/%61?%61=%61", PercentDecodeUnreserved { strict: false }, Some("/a?a=a")),
            ("/%3F?foo=bar", PercentDecodeUnreserved { strict: false }, Some("/%3F?foo=bar")),
            ("/%%36%36", PercentDecodeUnreserved { strict: false }, Some("/%66")),
            ("/%%36%36", PercentDecodeUnreserved { strict: true }, None),
            ("*", PercentDecodeUnreserved { strict: true }, Some("*")),
            ("/%61?%61=%61", PercentDecodeUnreserved { strict: true }, Some("/a?a=a")),
            ("/%3F?foo=bar", PercentDecodeUnreserved { strict: true }, Some("/%3F?foo=bar")),
            // fragments
            ("/#foo", FragmentStrip, Some("/")),
            ("/%23foo", FragmentStrip, Some("/%23foo")),
            ("*", FragmentStrip, Some("*")),
            ("/#foo", FragmentEncode, Some("/%23foo")),
            ("/#foo/#foo", FragmentEncode, Some("/%23foo/%23foo")),
            ("/%23foo", FragmentEncode, Some("/%23foo")),
            ("*", FragmentEncode, Some("*")),
            // hostile inputs
            ("/%", PercentDecodeUnreserved { strict: false }, Some("/%")),
            ("/%", PercentDecodeUnreserved { strict: true }, None),
            ("/%2", PercentDecodeUnreserved { strict: false }, Some("/%2")),
            ("/%2", PercentToUppercase { strict: false }, Some("/%2")),
            ("/%2", PercentToUppercase { strict: true }, None),
            ("/%2f", PercentDecodeUnreserved { strict: false }, Some("/%2f")),
            ("/%2f", PercentToUppercase { strict: false }, Some("/%2F")),
            ("/%zz", PercentDecodeUnreserved { strict: true }, None),
            ("/%zz", PercentDecodeUnreserved { strict: false }, Some("/%zz")),
            ("http://h/..", PathStripDotDot { full: false }, Some("http://h/..")),
            ("http://h/../..", PathStripDotDot { full: false }, Some("http://h/../..")),
            ("http://h/../..", PathStripDotDot { full: true }, Some("http://h/")),
            ("http://h/%61", PercentDecodeUnreserved { strict: false }, Some("http://h/a")),
            ("http://h", PathStripDot, Some("http://h")),
            ("/%0a", PercentDecodeUnreserved { strict: false }, Some("/%0a")),
            ("/a%20b", PercentDecodeUnreserved { strict: false }, Some("/a%20b")),
            ("/a%20b", PercentToUppercase { strict: false }, Some("/a%20b")),
        ];
        for (url, n, want) in cases {
            assert_eq!(run(url, *n).as_deref(), *want, "{n:?} on {url:?}");
        }
    }

    /// Whatever the input, no panic and no byte a request target may not hold.
    #[test]
    fn hostile_bytes_never_panic_and_stay_safe() {
        let inputs: &[&[u8]] = &[b"", b"%", b"%2", b"%%", b"/..%", b"/\x00\r\n ", b"?", b"#", b"//..//", b"/%\xff\xfe"];
        let all = [
            FragmentEncode,
            FragmentStrip,
            PathMergeSlashes,
            PathStripDot,
            PathStripDotDot { full: false },
            PathStripDotDot { full: true },
            PercentDecodeUnreserved { strict: false },
            PercentDecodeUnreserved { strict: true },
            PercentToUppercase { strict: false },
            PercentToUppercase { strict: true },
            QuerySortByName,
        ];
        for input in inputs {
            for n in all {
                if let Ok(out) = normalize(input, n) {
                    assert!(out.iter().all(|&b| b > b' ' && b < 0x7f));
                }
            }
        }
    }
}
