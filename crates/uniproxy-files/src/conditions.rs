//! The preconditions of RFC 9110 13.2.2, evaluated in its order, and the If-Range condition
//! (13.1.5). A list of entity tags is read over all its fields. A header that does not parse
//! is handled as the RFC says for that header.

use uniproxy_time::parse_http_date;

use crate::fields::{has, trim, values};
use crate::validator::Validator;

/// What the preconditions say before any range is looked at.
pub(crate) enum Verdict {
    Proceed,
    /// 304: the client's copy is current.
    NotModified,
    /// 412.
    Failed,
}

/// Steps 1 to 4 of RFC 9110 13.2.2. Step 5, If-Range, is `if_range_holds`.
pub(crate) fn evaluate<'a, I>(headers: I, modified: i64, tag: &Validator) -> Verdict
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    // If-Match wins over If-Unmodified-Since, and If-None-Match over If-Modified-Since: the
    // entity tag is the better validator, the date is only for older caches.
    if has(&headers, b"if-match") {
        let s = scan(values(headers.clone(), b"if-match"), tag, true);
        if s.malformed || !(s.star || s.matched) {
            return Verdict::Failed;
        }
    } else if let Some(date) = single_date(values(headers.clone(), b"if-unmodified-since"))
        && modified > date
    {
        return Verdict::Failed;
    }
    if has(&headers, b"if-none-match") {
        // A malformed list does not match, so the request goes on as if it were absent.
        let s = scan(values(headers.clone(), b"if-none-match"), tag, false);
        if !s.malformed && (s.star || s.matched) {
            return Verdict::NotModified;
        }
    } else if let Some(date) = single_date(values(headers.clone(), b"if-modified-since"))
        && modified <= date
    {
        return Verdict::NotModified;
    }
    Verdict::Proceed
}

/// The If-Range condition. True when there is no If-Range, so that Range applies as it is.
/// Anything that is not an exact match is false, and the Range is then ignored.
pub(crate) fn if_range_holds<'a, I>(headers: I, modified: i64, tag: &Validator) -> bool
where
    I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    let mut found = values(headers, b"if-range");
    let Some(value) = found.next() else {
        return true;
    };
    if found.next().is_some() {
        return false;
    }
    if value.starts_with(b"\"") || value.starts_with(b"W/") {
        // A strong comparison: a weak tag never matches (RFC 9110 13.1.5).
        match entity_tag(value) {
            Some((weak, inner, rest)) => rest.is_empty() && !weak && inner == tag.inner.as_bytes(),
            None => false,
        }
    } else {
        // An exact match with the Last-Modified value, not an "earlier or equal" one.
        parse_date(value) == Some(modified)
    }
}

/// The result of reading one list of entity tags.
#[derive(Default)]
struct Scan {
    elements: usize,
    star: bool,
    matched: bool,
    malformed: bool,
}

/// Reads a list of entity tags over all its fields. `strong`: a weak tag never matches. Any
/// malformed element makes the whole list malformed, and `*` must stand alone.
fn scan<'a>(fields: impl Iterator<Item = &'a [u8]>, tag: &Validator, strong: bool) -> Scan {
    let mut s = Scan::default();
    for field in fields {
        let mut rest = field;
        loop {
            rest = trim(rest);
            match rest.split_first() {
                None => break,
                Some((&b',', after)) => {
                    // An empty element is allowed (RFC 9110 5.6.1).
                    rest = after;
                    continue;
                }
                Some((&b'*', after)) => {
                    s.star = true;
                    s.elements += 1;
                    rest = after;
                }
                Some(_) => {
                    let Some((weak, inner, after)) = entity_tag(rest) else {
                        return Scan { malformed: true, ..s };
                    };
                    s.elements += 1;
                    if inner == tag.inner.as_bytes() && (!strong || !weak) {
                        s.matched = true;
                    }
                    rest = after;
                }
            }
            // After an element: white space, then a comma or the end of the list.
            rest = trim(rest);
            match rest.split_first() {
                None => {}
                Some((&b',', after)) => rest = after,
                Some(_) => return Scan { malformed: true, ..s },
            }
        }
    }
    if s.star && s.elements > 1 {
        s.malformed = true;
    }
    s
}

/// An entity tag at the start of `s`: `[W/]"opaque"`. Returns weak, the opaque part and what
/// follows it. RFC 9110 8.8.3: `W/` is case-sensitive.
fn entity_tag(s: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let (weak, s) = match s.strip_prefix(b"W/") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let body = s.strip_prefix(b"\"")?;
    let end = body.iter().position(|&b| b == b'"')?;
    let inner = body.get(..end)?;
    if !inner.iter().all(|&b| etagc(b)) {
        return None;
    }
    Some((weak, inner, body.get(end + 1..)?))
}

/// `etagc = %x21 / %x23-7E / obs-text`: no quote, no control character, no space.
fn etagc(b: u8) -> bool {
    b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80
}

/// The one HTTP-date of a field. Several fields, several dates, or a value that does not
/// parse: `None`, which means the header is ignored (RFC 9110 13.1.3, 13.1.4).
fn single_date<'a>(fields: impl Iterator<Item = &'a [u8]>) -> Option<i64> {
    let mut fields = fields;
    let value = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    parse_date(value)
}

/// An HTTP-date in any of the three forms. More than one comma means a list of dates.
fn parse_date(value: &[u8]) -> Option<i64> {
    if value.iter().filter(|&&b| b == b',').count() > 1 {
        return None;
    }
    parse_http_date(value)
}
