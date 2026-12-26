//! Deciding whether a response is compressed, and with which algorithm.
//!
//! The rules follow HAProxy's `flt_http_comp.c` (the refusal list) and RFC 9110 12.5.3 (the
//! `Accept-Encoding` grammar and q-values). Everything here is a pure function of the two
//! header blocks: no I/O, no allocation on the success path beyond a small vector of
//! codings, and no panics on any input. Malformed input never compresses.

use crate::policy::{is_tchar, trim_ows};
use crate::{Algo, Policy};

/// One header field as seen by the proxy. Names are compared case-insensitively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

impl<'a> Header<'a> {
    pub fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Header { name, value }
    }
}

/// The request side of an exchange.
#[derive(Debug, Clone, Copy)]
pub struct RequestHead<'a> {
    /// The request method is HEAD. A HEAD response has no body to compress.
    pub head: bool,
    /// The request is HTTP/1.1 or later. HAProxy does not compress for HTTP/1.0 clients.
    pub http11: bool,
    pub headers: &'a [Header<'a>],
}

/// The response side of an exchange.
#[derive(Debug, Clone, Copy)]
pub struct ResponseHead<'a> {
    pub status: u16,
    /// The response is HTTP/1.1 or later.
    pub http11: bool,
    pub headers: &'a [Header<'a>],
}

/// Chooses the response coding, or `None` to send the response as it is.
///
/// Both halves must allow compression: the request must accept one of the policy's
/// algorithms, and the response must be eligible (status, framing, type, size, no
/// `Content-Encoding`, no `no-transform`, a valid ETag).
pub fn negotiate(policy: &Policy, req: &RequestHead<'_>, resp: &ResponseHead<'_>) -> Option<Algo> {
    let algo = accepted_algo(policy, req)?;
    if req.head || !is_eligible(policy, resp) {
        return None;
    }
    Some(algo)
}

/// Whether `offload` asks the proxy to strip `Accept-Encoding` from the request it forwards.
///
/// Called on the request, before the response is known, as HAProxy does. It is true only
/// when the client would get a compressed response from this policy, so the stripped header
/// never leaves the backend without a reason to compress.
pub fn should_strip_accept_encoding(policy: &Policy, req: &RequestHead<'_>) -> bool {
    policy.offload && accepted_algo(policy, req).is_some()
}

/// The best algorithm the request accepts. Client q-values decide. Ties go to the policy's
/// preference order. A coding with q=0 is never chosen.
fn accepted_algo(policy: &Policy, req: &RequestHead<'_>) -> Option<Algo> {
    if !req.http11 || policy.algorithms.is_empty() || legacy_browser_refused(req.headers) {
        return None;
    }
    let codings = parse_accept_encoding(req.headers)?;
    let mut best: Option<(Algo, u16)> = None;
    for &algo in &policy.algorithms {
        let q = effective_q(&codings, algo);
        if q == 0 {
            continue;
        }
        match best {
            Some((_, best_q)) if best_q >= q => {}
            _ => best = Some((algo, q)),
        }
    }
    best.map(|(algo, _)| algo)
}

/// Explicit entries for the algorithm (or its alias) win over `*`. With several entries for
/// one coding, the highest q wins. Without an entry and without `*`, the coding is not
/// acceptable (q=0).
fn effective_q(codings: &[(&[u8], u16)], algo: Algo) -> u16 {
    let explicit = codings
        .iter()
        .filter(|(token, _)| algo.matches_coding(token))
        .map(|&(_, q)| q)
        .max();
    if let Some(q) = explicit {
        return q;
    }
    codings
        .iter()
        .filter(|(token, _)| *token == b"*")
        .map(|&(_, q)| q)
        .max()
        .unwrap_or(0)
}

/// Parses every `Accept-Encoding` field line (RFC 9110 5.3: they combine as one list).
/// Returns `(coding, q)` with q in thousandths. Any malformed element makes the whole header
/// malformed, so the result is `None`. Empty list elements are allowed, as RFC 9110 5.6.1
/// says. Weights are `q=` with a valid qvalue (RFC 9110 12.4.2). Any other parameter is
/// malformed.
fn parse_accept_encoding<'a>(headers: &[Header<'a>]) -> Option<Vec<(&'a [u8], u16)>> {
    let mut out = Vec::new();
    for value in values(headers, b"accept-encoding") {
        for element in value.split(|&b| b == b',') {
            let element = trim_ows(element);
            if element.is_empty() {
                continue;
            }
            let mut parts = element.split(|&b| b == b';');
            let coding = trim_ows(parts.next()?);
            if coding.is_empty() || !coding.iter().all(|&b| is_tchar(b)) {
                return None;
            }
            let mut q = None;
            for param in parts {
                let qvalue = strip_q_prefix(trim_ows(param))?;
                if q.is_some() {
                    return None;
                }
                q = Some(parse_qvalue(qvalue)?);
            }
            out.push((coding, q.unwrap_or(1000)));
        }
    }
    Some(out)
}

/// `q=` (case-insensitive name, RFC 9110 ABNF strings) followed by the value.
fn strip_q_prefix(param: &[u8]) -> Option<&[u8]> {
    match param {
        [q, b'=', rest @ ..] if q.eq_ignore_ascii_case(&b'q') => Some(rest),
        _ => None,
    }
}

/// `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`, returned in thousandths.
fn parse_qvalue(v: &[u8]) -> Option<u16> {
    let (int, frac) = match v.split_first() {
        Some((b'0', rest)) => (0u16, rest),
        Some((b'1', rest)) => (1000u16, rest),
        _ => return None,
    };
    if frac.is_empty() {
        return Some(int);
    }
    let digits = frac.strip_prefix(b".")?;
    if digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if int == 1000 {
        return digits.iter().all(|&d| d == b'0').then_some(1000);
    }
    let mut frac_thousandths = 0u16;
    for i in 0..3 {
        let d = digits.get(i).map_or(0, |d| d - b'0');
        frac_thousandths = frac_thousandths * 10 + u16::from(d);
    }
    Some(frac_thousandths)
}

/// HAProxy refuses `Mozilla/4` user agents (old Netscape) unless they are MSIE 6 with
/// SP2 or later (`SV1`) or MSIE 7 and later. The byte offsets are HAProxy's.
fn legacy_browser_refused(headers: &[Header<'_>]) -> bool {
    let Some(ua) = values(headers, b"user-agent").next() else {
        return false;
    };
    if ua.len() < 9 || &ua[..9] != b"Mozilla/4" {
        return false;
    }
    let exempt = ua.len() >= 31
        && &ua[25..30] == b"MSIE "
        && ua[30] >= b'6'
        && (ua[30] != b'6' || (ua.len() >= 54 && &ua[51..54] == b"SV1"));
    !exempt
}

/// Everything about a response that makes it ineligible. Not an HTTP-level validation: it
/// only says "compressing this is unsafe or pointless".
pub fn is_eligible(policy: &Policy, resp: &ResponseHead<'_>) -> bool {
    if !matches!(resp.status, 200..=203) || !resp.http11 {
        return false;
    }
    let h = resp.headers;
    if values(h, b"content-encoding").next().is_some() {
        return false;
    }
    if values(h, b"cache-control").any(|v| contains_ci(v, b"no-transform")) {
        return false;
    }
    if !etag_is_compressible(h) {
        return false;
    }
    let content_length = match content_length(h) {
        Some(cl) => cl,
        None => return false,
    };
    let has_te = values(h, b"transfer-encoding").next().is_some();
    match (content_length, has_te) {
        // Both framings present is ambiguous (RFC 9112 6.3): do not touch it.
        (Some(_), true) => return false,
        // Close-delimited bodies cannot be re-framed safely: HAProxy refuses them too.
        (None, false) => return false,
        (None, true) if !chunked_is_last(h) => return false,
        (None, true) => {}
        (Some(len), false) if len == 0 || len < policy.min_size => return false,
        (Some(_), false) => {}
    }
    let mut content_types = values(h, b"content-type");
    match (content_types.next(), content_types.next()) {
        (Some(ct), None) => policy.content_type_allowed(ct),
        _ => false,
    }
}

/// No ETag, or exactly one well-formed one. Multiple ETags, or a malformed one, refuse.
fn etag_is_compressible(headers: &[Header<'_>]) -> bool {
    let mut etags = values(headers, b"etag");
    match (etags.next(), etags.next()) {
        (None, _) => true,
        (Some(tag), None) => valid_entity_tag(tag),
        (Some(_), Some(_)) => false,
    }
}

/// `entity-tag = [ weak ] opaque-tag`, `opaque-tag = DQUOTE *etagc DQUOTE`,
/// `etagc = %x21 / %x23-7E / obs-text`. `W/` is case-sensitive (RFC 9110 8.8.3).
fn valid_entity_tag(tag: &[u8]) -> bool {
    let opaque = tag.strip_prefix(b"W/").unwrap_or(tag);
    match opaque {
        [b'"', inner @ .., b'"'] => inner
            .iter()
            .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80),
        _ => false,
    }
}

/// The response has a `Content-Length`: returns its value. `Err`-like `None` means the
/// header is malformed or repeated with different values. Outer `Some(None)` means absent.
fn content_length(headers: &[Header<'_>]) -> Option<Option<u64>> {
    let mut found: Option<u64> = None;
    for value in values(headers, b"content-length") {
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut n: u64 = 0;
        for &d in value {
            n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
        }
        match found {
            Some(prev) if prev != n => return None,
            _ => found = Some(n),
        }
    }
    Some(found)
}

/// The last transfer coding across all `Transfer-Encoding` lines is `chunked`.
fn chunked_is_last(headers: &[Header<'_>]) -> bool {
    let last = values(headers, b"transfer-encoding")
        .flat_map(|v| v.split(|&b| b == b','))
        .map(trim_ows)
        .filter(|t| !t.is_empty())
        .last();
    matches!(last, Some(t) if t.eq_ignore_ascii_case(b"chunked"))
}

/// Values of every field line with this name, in order. `name` must be lower case.
pub(crate) fn values<'a, 'h>(
    headers: &'h [Header<'a>],
    name: &'static [u8],
) -> impl Iterator<Item = &'a [u8]> + 'h {
    headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value)
}

pub(crate) fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}
