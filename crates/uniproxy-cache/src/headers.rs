//! Parsing helpers for header values: lists, Cache-Control, accept-encoding, entity tags.

/// Optional whitespace (RFC 9110 section 5.6.3).
pub(crate) fn trim_ows(v: &[u8]) -> &[u8] {
    let is_ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = v.iter().position(|b| !is_ows(b)).unwrap_or(v.len());
    let end = v.iter().rposition(|b| !is_ows(b)).map_or(start, |i| i + 1);
    &v[start..end]
}

/// ASCII case-insensitive comparison against a literal.
pub(crate) fn is(name: &[u8], literal: &str) -> bool {
    name.eq_ignore_ascii_case(literal.as_bytes())
}

/// Splits a comma-separated header list. Commas inside double quotes do not split, so
/// `"a,b", "c"` gives two items. Empty items are dropped.
pub(crate) fn split_list(v: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in v.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b',' {
            out.push(trim_ows(&v[start..i]));
            start = i + 1;
        }
    }
    out.push(trim_ows(&v[start..]));
    out.retain(|s| !s.is_empty());
    out
}

/// Removes one pair of surrounding double quotes, if present.
fn unquote(v: &[u8]) -> &[u8] {
    if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

/// Strict decimal parse: digits only, no sign, no overflow.
pub(crate) fn parse_u64(v: &[u8]) -> Option<u64> {
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    v.iter().try_fold(0u64, |acc, b| {
        acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// The directives of one or more Cache-Control lines, as the cache cares about them.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CacheControl {
    pub public: bool,
    pub private: bool,
    pub no_cache: bool,
    pub no_store: bool,
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    /// Without having asked the server again, nobody gets the answer once it is not fresh any more
    /// (`must-revalidate`, `proxy-revalidate`).
    pub is_strict: bool,
    /// RFC 5861. What is no number is none at all: 0.
    pub stale_if_error: Option<u64>,
    pub stale_while_revalidate: Option<u64>,
    /// A numeric directive did not parse, or repeated with conflicting values.
    pub invalid: bool,
    /// Request only: `max-age`, `max-stale` or `min-fresh` is present. HAProxy skips the
    /// lookup for these.
    pub request_bypass: bool,
}

impl CacheControl {
    pub(crate) fn absorb(&mut self, value: &[u8]) {
        for item in split_list(value) {
            let (name, arg) = match item.iter().position(|b| *b == b'=') {
                Some(i) => (trim_ows(&item[..i]), Some(trim_ows(&item[i + 1..]))),
                None => (item, None),
            };
            if is(name, "public") {
                self.public = true;
            } else if is(name, "private") {
                self.private = true;
            } else if is(name, "no-cache") {
                self.no_cache = true;
            } else if is(name, "no-store") {
                self.no_store = true;
            } else if is(name, "max-age") {
                self.request_bypass = true;
                self.absorb_seconds(arg, false);
            } else if is(name, "s-maxage") {
                self.absorb_seconds(arg, true);
            } else if is(name, "max-stale") || is(name, "min-fresh") {
                self.request_bypass = true;
            } else if is(name, "must-revalidate") || is(name, "proxy-revalidate") {
                self.is_strict = true;
            } else if is(name, "stale-if-error") {
                shortest(&mut self.stale_if_error, arg);
            } else if is(name, "stale-while-revalidate") {
                shortest(&mut self.stale_while_revalidate, arg);
            }
        }
    }

    fn absorb_seconds(&mut self, arg: Option<&[u8]>, is_s_maxage: bool) {
        let Some(value) = arg.and_then(|a| parse_u64(unquote(trim_ows(a)))) else {
            self.invalid = true;
            return;
        };
        let slot = if is_s_maxage {
            &mut self.s_maxage
        } else {
            &mut self.max_age
        };
        match *slot {
            Some(prev) if prev != value => self.invalid = true,
            _ => *slot = Some(value),
        }
    }
}

/// Of a directive that comes more than once, the shortest time counts.
fn shortest(slot: &mut Option<u64>, arg: Option<&[u8]>) {
    let told = arg.and_then(|a| parse_u64(unquote(trim_ows(a)))).unwrap_or(0);
    *slot = Some(slot.map_or(told, |before| before.min(told)));
}

/// Normalizes one or more accept-encoding lines into a canonical byte string.
///
/// Codings are lowercased and sorted, so order and case do not matter. A weight of 1 is
/// the default and is dropped, so `gzip;q=1.0` equals `gzip`. Other weights are kept,
/// because the server may choose differently when weights differ.
///
/// That is for a list as RFC 9110 has it (12.5.3). How a server takes any other one nobody knows, nor one
/// that says two things of a coding: such a list is only equal to itself, and to no other.
pub(crate) fn normalize_accept_encoding(lines: &[&[u8]]) -> Vec<u8> {
    let Some(items) = codings(lines) else {
        // (No coding begins with this.)
        return [b"?", &*lines.join(&b'\n')].concat();
    };
    let mut out = Vec::new();
    for (i, (coding, q)) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(coding);
        if *q != 1000 {
            out.extend_from_slice(b";q=");
            out.extend_from_slice(format_q(*q).as_bytes());
        }
    }
    out
}

/// The codings with their weights, sorted, each of them once. `None`: these lines are not a list of them.
fn codings(lines: &[&[u8]]) -> Option<Vec<(Vec<u8>, u32)>> {
    let mut items: Vec<(Vec<u8>, u32)> = Vec::new();
    for item in lines.iter().flat_map(|line| split_list(line)) {
        let (coding, q) = match item.iter().position(|b| *b == b';') {
            Some(at) => (trim_ows(&item[..at]), canonical_q(weight_value(trim_ows(&item[at + 1..]))?)?),
            None => (trim_ows(item), 1000),
        };
        if coding.is_empty() || !coding.iter().all(|b| is_tchar(*b)) {
            return None;
        }
        items.push((coding.to_ascii_lowercase(), q));
    }
    items.sort();
    items.dedup();
    let is_said_twice = items.windows(2).any(|two| two[0].0 == two[1].0);
    // (An empty list refuses all codings, and no list at all refuses none.)
    let is_empty = items.is_empty() && !lines.is_empty();
    (!is_said_twice && !is_empty).then_some(items)
}

/// RFC 9110 5.6.2.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The value of a `q` parameter, which has no white space around its `=`.
fn weight_value(param: &[u8]) -> Option<&[u8]> {
    param.strip_prefix(b"q=").or_else(|| param.strip_prefix(b"Q="))
}

/// Parses a qvalue (RFC 9110 section 12.4.2) into thousandths, or `None` if malformed.
fn canonical_q(v: &[u8]) -> Option<u32> {
    let (int_part, frac) = match v.iter().position(|b| *b == b'.') {
        Some(i) => (&v[..i], &v[i + 1..]),
        None => (v, &b""[..]),
    };
    if frac.len() > 3 || !frac.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let whole = match int_part {
        b"0" => 0,
        b"1" => 1000,
        _ => return None,
    };
    if whole == 1000 && frac.iter().any(|b| *b != b'0') {
        return None;
    }
    let mut frac_value = 0u32;
    for (i, b) in frac.iter().enumerate() {
        frac_value += u32::from(b - b'0') * 10u32.pow(2 - i as u32);
    }
    Some(whole + frac_value)
}

fn format_q(thousandths: u32) -> String {
    if thousandths == 0 {
        return "0".to_owned();
    }
    let digits = format!("{thousandths:03}");
    format!("0.{}", digits.trim_end_matches('0'))
}

/// The opaque part of an entity tag, with any `W/` prefix removed.
fn opaque_tag(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

/// Weak comparison (RFC 9110 section 8.8.3.2): tags match when their opaque parts match.
pub(crate) fn etag_weak_eq(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (trim_ows(a), trim_ows(b));
    !a.is_empty() && opaque_tag(a) == opaque_tag(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_split_respects_quotes_and_drops_empties() {
        let items = split_list(br#""a,b", c ,, "d\",e""#);
        assert_eq!(items, vec![&br#""a,b""#[..], b"c", br#""d\",e""#]);
    }

    /// One server reads such a list in one way and the next one in another.
    #[test]
    fn a_list_that_is_not_as_it_should_be_is_like_no_other() {
        let odd: [&[&[u8]]; 20] = [
            &[b"gzip; q = 0"], &[b"gzip;q= 0"], &[b"gzip ;Q =0"], &[b"gzip;q=2"], &[b"gzip;q=0.0001"], &[b"gzip;q="], &[b"gzip;"],
            &[b"gzip;x=1"], &[b"gzip;level=9;q=1"], &[b"gzip;q=1;x"], &[b"gzip;q=0;q=1"], &[b"gzip;q=1;q=0"], &[b"gzip x"], &[b";q=1"],
            &[b"\"gzip, br\""], &[b"gzip, gzip;q=0"], &[b"gzip;q=0, gzip"], &[b"gzip", b"GZIP;q=0.5"], &[b""], &[b", ,"],
        ];
        let good: [&[&[u8]]; 7] = [&[], &[b"gzip"], &[b"gzip;q=0"], &[b"gzip, br"], &[b"gzip;q=0.5"], &[b"br"], &[b"*"]];
        for (i, one) in odd.iter().enumerate() {
            let is = normalize_accept_encoding(one);
            assert_eq!(is, normalize_accept_encoding(one));
            for other in odd[..i].iter().chain(&good) {
                assert_ne!(is, normalize_accept_encoding(other), "{:?} {:?}", String::from_utf8_lossy(&one.concat()), String::from_utf8_lossy(&other.concat()));
            }
        }
        // One of many is enough.
        assert_ne!(normalize_accept_encoding(&[b"br, gzip;x"]), normalize_accept_encoding(&[b"br, gzip"]));
        assert_ne!(normalize_accept_encoding(&[b"br", b"gzip;x"]), normalize_accept_encoding(&[b"br"]));
        // These say the same as others in another way.
        for (one, other) in [(&b"gzip ; Q=0.500 ,, br"[..], &b"BR,gzip;q=0.5"[..]), (b"gzip, gzip;q=1.", b"gzip"), (b"gzip;q=0.0", b"gzip;q=0")] {
            assert_eq!(normalize_accept_encoding(&[one]), normalize_accept_encoding(&[other]));
        }
    }

    #[test]
    fn parse_u64_is_strict() {
        assert_eq!(parse_u64(b"0"), Some(0));
        assert_eq!(parse_u64(b"42"), Some(42));
        assert_eq!(parse_u64(b""), None);
        assert_eq!(parse_u64(b"+1"), None);
        assert_eq!(parse_u64(b"-1"), None);
        assert_eq!(parse_u64(b"12a"), None);
        assert_eq!(parse_u64(b"18446744073709551616"), None);
    }

    #[test]
    fn cache_control_reads_directives_and_flags_conflicts() {
        let mut cc = CacheControl::default();
        cc.absorb(b"public, max-age=60");
        cc.absorb(br#"s-maxage="30""#);
        assert!(cc.public);
        assert_eq!((cc.max_age, cc.s_maxage), (Some(60), Some(30)));
        assert!(!cc.invalid);

        let mut conflict = CacheControl::default();
        conflict.absorb(b"max-age=1, max-age=2");
        assert!(conflict.invalid);

        let mut bad = CacheControl::default();
        bad.absorb(b"max-age=abc");
        assert!(bad.invalid);

        let mut private = CacheControl::default();
        private.absorb(br#"private="set-cookie""#);
        assert!(private.private);
    }

    #[test]
    fn accept_encoding_is_order_case_and_default_weight_insensitive() {
        let a = normalize_accept_encoding(&[b"gzip, br"]);
        let b = normalize_accept_encoding(&[b"BR,gzip"]);
        assert_eq!(a, b);
        assert_eq!(normalize_accept_encoding(&[b"gzip;q=1.000"]), b"gzip");
        assert_ne!(
            normalize_accept_encoding(&[b"gzip;q=0.5"]),
            normalize_accept_encoding(&[b"gzip"])
        );
        assert_eq!(normalize_accept_encoding(&[b"gzip;q=0.50"]), b"gzip;q=0.5");
        assert_eq!(normalize_accept_encoding(&[b"gzip", b"br"]), b"br,gzip");
    }

    #[test]
    fn weak_comparison_ignores_the_w_prefix() {
        assert!(etag_weak_eq(b"W/\"x\"", b"\"x\""));
        assert!(etag_weak_eq(b"\"x\"", b"\"x\""));
        assert!(!etag_weak_eq(b"\"x\"", b"\"y\""));
        assert!(!etag_weak_eq(b"", b""));
    }
}
