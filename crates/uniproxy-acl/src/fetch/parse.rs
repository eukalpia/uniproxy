//! Byte-level parsers shared by the fetch implementations. Everything here borrows from its
//! input; the only allocations are in `base64_decode` and the `*_names` joiners (callers).
//!
//! Grammar decisions that the HAProxy docs leave open are written next to each function.

use std::borrow::Cow;

use crate::ctx::Ctx;

/// Which header block a fetch reads: request (`req.*`, plain `hdr`) or response (`res.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dir {
    Req,
    Res,
}

impl Dir {
    pub(super) fn count(self, ctx: &dyn Ctx) -> usize {
        match self {
            Dir::Req => ctx.req_header_count(),
            Dir::Res => ctx.res_header_count(),
        }
    }

    pub(super) fn get(self, ctx: &dyn Ctx, i: usize) -> Option<(&[u8], &[u8])> {
        match self {
            Dir::Req => ctx.req_header(i),
            Dir::Res => ctx.res_header(i),
        }
    }
}

/// Strips HTTP optional whitespace (SP and HTAB) from both ends.
pub(super) fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if *first == b' ' || *first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if *last == b' ' || *last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Header and cookie names compare ASCII case-insensitively.
pub(super) fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Header fields of `dir` whose name is `name` (all fields when `None`), in received order.
/// Values are raw; nothing is split or trimmed here.
pub(super) fn fields<'c, 'n>(
    ctx: &'c dyn Ctx,
    dir: Dir,
    name: Option<&'n [u8]>,
) -> impl Iterator<Item = (&'c [u8], &'c [u8])> + use<'c, 'n> {
    (0..dir.count(ctx))
        .filter_map(move |i| dir.get(ctx, i))
        .filter(move |(k, _)| name.is_none_or(|want| same_name(k, want)))
}

/// HAProxy header "parts": every header value split on commas, each part trimmed. An empty
/// value is one empty part; `a,,b` gives three parts.
pub(super) fn parts<'c, 'n>(
    ctx: &'c dyn Ctx,
    dir: Dir,
    name: Option<&'n [u8]>,
) -> impl Iterator<Item = &'c [u8]> + use<'c, 'n> {
    fields(ctx, dir, name).flat_map(|(_, value)| value.split(|&b| b == b',').map(trim_ows))
}

/// Maps a 1-based occurrence (`occ > 0`, from the first) or a negative one (`occ < 0`, from
/// the last) onto an index into a list of `total` items. `0`, out-of-range and overflowing
/// values give `None`.
pub(super) fn occurrence_index(total: usize, occ: i64) -> Option<usize> {
    match occ {
        0 => None,
        n if n > 0 => {
            let n = usize::try_from(n).ok()?;
            (n <= total).then(|| n - 1)
        }
        n => {
            let back = usize::try_from(n.checked_neg()?).ok()?;
            total.checked_sub(back)
        }
    }
}

/// The selected comma part (see [`parts`]) of the headers named `name`.
pub(super) fn nth_part<'c>(ctx: &'c dyn Ctx, dir: Dir, name: &[u8], occ: i64) -> Option<&'c [u8]> {
    let total = parts(ctx, dir, Some(name)).count();
    let index = occurrence_index(total, occ)?;
    parts(ctx, dir, Some(name)).nth(index)
}

/// The selected full header line value (no comma split, OWS trimmed).
pub(super) fn nth_field<'c>(ctx: &'c dyn Ctx, dir: Dir, name: &[u8], occ: i64) -> Option<&'c [u8]> {
    let total = fields(ctx, dir, Some(name)).count();
    let index = occurrence_index(total, occ)?;
    fields(ctx, dir, Some(name))
        .nth(index)
        .map(|(_, v)| trim_ows(v))
}

/// Cookie pairs of one direction, in order.
///
/// Request: every `;`-separated segment of every `Cookie` header is a cookie.
/// Response: only the first segment of each `Set-Cookie` line is; the rest are attributes
/// (`Path=`, `Max-Age=`, ...).
///
/// A segment without `=` or with an empty name is not a cookie. Names and values are
/// OWS-trimmed; values are not unquoted.
pub(super) fn cookie_pairs<'c>(
    ctx: &'c dyn Ctx,
    dir: Dir,
) -> impl Iterator<Item = (&'c [u8], &'c [u8])> + 'c {
    let (header, take) = match dir {
        Dir::Req => (&b"cookie"[..], usize::MAX),
        Dir::Res => (&b"set-cookie"[..], 1),
    };
    fields(ctx, dir, Some(header))
        .flat_map(move |(_, value)| value.split(|&b| b == b';').take(take))
        .filter_map(|segment| {
            let segment = trim_ows(segment);
            let eq = segment.iter().position(|&b| b == b'=')?;
            let name = trim_ows(&segment[..eq]);
            (!name.is_empty()).then(|| (name, trim_ows(&segment[eq + 1..])))
        })
}

/// Decimal integer with an optional leading sign. Leading or trailing junk, an empty string
/// and overflow give `None`.
pub(super) fn parse_decimal(s: &[u8]) -> Option<i64> {
    let (negative, digits) = match s.first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: i64 = 0;
    for &d in digits {
        let d = i64::from(d - b'0');
        value = if negative {
            value.checked_mul(10)?.checked_sub(d)?
        } else {
            value.checked_mul(10)?.checked_add(d)?
        };
    }
    Some(value)
}

/// Splits a request target in origin form (`/path?query`) from absolute form
/// (`http://host[:port]/path?query`). `None` for `*` and authority-form.
///
/// Absolute form without a path gives `/`. The result borrows unless a `/` had to be added
/// (`http://host?q` becomes `/?q`).
pub(super) fn origin_form(url: &[u8]) -> Option<Cow<'_, [u8]>> {
    if url.first() == Some(&b'/') {
        return Some(Cow::Borrowed(url));
    }
    let scheme_end = url.windows(3).position(|w| w == b"://")?;
    if !valid_scheme(&url[..scheme_end]) {
        return None;
    }
    let rest = &url[scheme_end + 3..];
    let authority_end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    match tail.first() {
        Some(b'/') => Some(Cow::Borrowed(tail)),
        Some(_) => {
            let mut owned = Vec::with_capacity(tail.len() + 1);
            owned.push(b'/');
            owned.extend_from_slice(tail);
            Some(Cow::Owned(owned))
        }
        None => Some(Cow::Borrowed(&b"/"[..])),
    }
}

fn valid_scheme(scheme: &[u8]) -> bool {
    scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The authority of an absolute-form target, without userinfo.
pub(super) fn authority(url: &[u8]) -> Option<&[u8]> {
    let scheme_end = url.windows(3).position(|w| w == b"://")?;
    if !valid_scheme(&url[..scheme_end]) {
        return None;
    }
    let rest = &url[scheme_end + 3..];
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let auth = &rest[..end];
    Some(match auth.iter().rposition(|&b| b == b'@') {
        Some(at) => &auth[at + 1..],
        None => auth,
    })
}

/// Splits `[v6]:port`, `v4:port` or `name` into (host, port text). Bracketed hosts keep their
/// brackets stripped; any other host with more than one colon is malformed.
pub(super) fn split_host_port(auth: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if let Some(inner) = auth.strip_prefix(b"[") {
        let close = inner.iter().position(|&b| b == b']')?;
        let host = &inner[..close];
        return match &inner[close + 1..] {
            [] => Some((host, None)),
            [b':', port @ ..] => Some((host, Some(port))),
            _ => None,
        };
    }
    match auth.iter().filter(|&&b| b == b':').count() {
        0 => Some((auth, None)),
        1 => {
            let colon = auth.iter().position(|&b| b == b':')?;
            Some((&auth[..colon], Some(&auth[colon + 1..])))
        }
        _ => None,
    }
}

/// Splits a `?`-free-or-not target at the first `?`: (before, after-without-`?`).
pub(super) fn split_query(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|&b| b == b'?') {
        Some(q) => (&target[..q], Some(&target[q + 1..])),
        None => (target, None),
    }
}

/// `name=value` pairs of a `&`/`;`/delimiter-separated list, see [`params`].
pub(super) fn name_value(segment: &[u8]) -> (&[u8], &[u8]) {
    match segment.iter().position(|&b| b == b'=') {
        Some(eq) => (&segment[..eq], &segment[eq + 1..]),
        None => (segment, &[]),
    }
}

/// Parameter segments of `src`, with the HAProxy rules of `url_param` / `body_param`:
///
/// - a segment starts right after a byte for which `is_start` holds (and at offset 0 when
///   `from_start` is set);
/// - it ends before the first byte for which `is_end` holds;
/// - empty segments are not parameters and are skipped by callers.
pub(super) fn params<'c>(
    src: &'c [u8],
    from_start: bool,
    is_start: impl Fn(u8) -> bool + Copy + 'c,
    is_end: impl Fn(u8) -> bool + Copy + 'c,
) -> impl Iterator<Item = &'c [u8]> + 'c {
    let starts = from_start.then_some(0).into_iter().chain(
        src.iter()
            .enumerate()
            .filter_map(move |(i, &b)| is_start(b).then_some(i + 1)),
    );
    starts
        .map(move |p| {
            let rest = &src[p..];
            let end = rest.iter().position(|&b| is_end(b)).unwrap_or(rest.len());
            &rest[..end]
        })
        .filter(|segment| !segment.is_empty())
}

/// Standard base64 (RFC 4648 alphabet, `=` padding required when the length is not a
/// multiple of 4). Non-canonical trailing bits are accepted. Whitespace, other characters
/// and misplaced `=` give `None`.
pub(super) fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let (chunks, _) = input.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len() * 3);
    let chunk_count = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        let is_last = index + 1 == chunk_count;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !is_last) {
            return None;
        }
        let data = &chunk[..4 - pad];
        let mut acc: u32 = 0;
        for &b in data {
            acc = (acc << 6) | u32::from(base64_value(b)?);
        }
        acc <<= 6 * pad as u32;
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

fn base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn occurrence_index_follows_haproxy_numbering() {
        assert_eq!(occurrence_index(3, 1), Some(0));
        assert_eq!(occurrence_index(3, 3), Some(2));
        assert_eq!(occurrence_index(3, 4), None);
        assert_eq!(occurrence_index(3, -1), Some(2));
        assert_eq!(occurrence_index(3, -3), Some(0));
        assert_eq!(occurrence_index(3, -4), None);
        assert_eq!(occurrence_index(3, 0), None);
        assert_eq!(occurrence_index(0, -1), None);
        assert_eq!(occurrence_index(3, i64::MIN), None);
        assert_eq!(occurrence_index(3, i64::MAX), None);
    }

    #[test]
    fn decimal_parsing_is_strict() {
        assert_eq!(parse_decimal(b"42"), Some(42));
        assert_eq!(parse_decimal(b"-7"), Some(-7));
        assert_eq!(parse_decimal(b"+7"), Some(7));
        assert_eq!(parse_decimal(b""), None);
        assert_eq!(parse_decimal(b"-"), None);
        assert_eq!(parse_decimal(b"4 2"), None);
        assert_eq!(parse_decimal(b"9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_decimal(b"-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_decimal(b"9223372036854775808"), None);
    }

    #[test]
    fn base64_round_trips_known_vectors() {
        assert_eq!(
            base64_decode(b"dXNlcjpwYXNz").as_deref(),
            Some(&b"user:pass"[..])
        );
        assert_eq!(base64_decode(b"dXNlcg==").as_deref(), Some(&b"user"[..]));
        assert_eq!(base64_decode(b"dXNlcjo=").as_deref(), Some(&b"user:"[..]));
        assert_eq!(base64_decode(b""), None);
        assert_eq!(base64_decode(b"dXNlcg="), None);
        assert_eq!(base64_decode(b"dXNl=cjp"), None);
        assert_eq!(base64_decode(b"dXNlcg==dXNlcg=="), None);
    }

    #[test]
    fn origin_form_handles_all_three_request_target_shapes() {
        assert_eq!(origin_form(b"/a?b").as_deref(), Some(&b"/a?b"[..]));
        assert_eq!(
            origin_form(b"http://h:80/a?b").as_deref(),
            Some(&b"/a?b"[..])
        );
        assert_eq!(origin_form(b"http://h").as_deref(), Some(&b"/"[..]));
        assert_eq!(origin_form(b"http://h?x").as_deref(), Some(&b"/?x"[..]));
        assert!(origin_form(b"*").is_none());
        assert!(origin_form(b"h:443").is_none());
        assert!(origin_form(b"1http://h/").is_none());
    }
}
