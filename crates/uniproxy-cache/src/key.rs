//! Cache keys.
//!
//! A primary key identifies a resource (method, scheme, host, and target) and the scope of the
//! request. Every field is length-prefixed, so no two different tuples can encode to the same
//! bytes. A secondary key (the "variant") holds the request's values for the headers the response
//! varies on.

use crate::headers::{is, normalize_accept_encoding, split_list, trim_ows};
use crate::view::RequestView;

/// Vary bit for `accept-encoding`.
pub(crate) const VARY_ACCEPT_ENCODING: u8 = 1 << 0;
/// Vary bit for `referer`.
pub(crate) const VARY_REFERER: u8 = 1 << 1;
/// Vary bit for `origin`.
pub(crate) const VARY_ORIGIN: u8 = 1 << 2;

/// The primary key of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Primary {
    /// The resource, then the scope.
    pub key: Vec<u8>,
    /// How long the part is that names the resource.
    resource: usize,
}

impl Primary {
    pub(crate) fn of(req: &RequestView<'_>) -> Self {
        let mut key = resource_key(req.scheme, req.host, req.target);
        let resource = key.len();
        push_field(&mut key, req.scope);
        Self { key, resource }
    }

    /// The key of a part of the answer: that of another scope of the same resource. (No scope of a whole answer ends
    /// like that.)
    pub(crate) fn part(&self, which: &str) -> Self {
        let mut key = self.resource().to_vec();
        push_field(&mut key, &[&self.key[self.resource + 4..], b"\npart ", which.as_bytes()].concat());
        Self { key, resource: self.resource }
    }

    /// The key of the whole answer, of which this is one of a part.
    pub(crate) fn whole(&self) -> Self {
        const PART: &[u8] = b"\npart ";
        let scope = &self.key[self.resource + 4..];
        let end = scope.windows(PART.len()).rposition(|w| w == PART).unwrap_or(scope.len());
        let mut key = self.resource().to_vec();
        push_field(&mut key, &scope[..end]);
        Self { key, resource: self.resource }
    }

    /// The key in `bytes`, if they are nothing but one.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        let mut skip = || {
            let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
            at = (at + 4).checked_add(usize::try_from(len).ok()?)?;
            (at <= bytes.len()).then_some(at)
        };
        // The method, the scheme, the host, the target; the scope.
        let ends = [skip()?, skip()?, skip()?, skip()?, skip()?];
        (ends[4] == bytes.len()).then(|| Self { key: bytes.to_vec(), resource: ends[3] })
    }

    pub(crate) fn resource(&self) -> &[u8] {
        &self.key[..self.resource]
    }

    pub(crate) fn scope(&self) -> &[u8] {
        &self.key[self.resource..]
    }
}

/// Names a resource. HEAD uses the GET key, so a HEAD request can be served from a
/// GET entry. The host is the routed host, lowercased; the target is kept byte for byte.
fn resource_key(scheme: &[u8], host: &[u8], target: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(scheme.len() + host.len() + target.len() + 16);
    push_field(&mut key, b"GET");
    push_field(&mut key, &scheme.to_ascii_lowercase());
    push_field(&mut key, &host.to_ascii_lowercase());
    push_field(&mut key, target);
    key
}

/// A short name for `parts`: other parts have another one.
pub fn fingerprint(parts: &[&[u8]]) -> [u8; 16] {
    let mut all = Vec::new();
    parts.iter().for_each(|part| push_field(&mut all, part));
    let mut out = [0; 16];
    out.copy_from_slice(&blake3::hash(&all).as_bytes()[..16]);
    out
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// Parses one or more Vary lines into a bit mask. Returns `None` for `*` or for any name
/// outside the three supported headers.
pub(crate) fn parse_vary(lines: &[&[u8]]) -> Option<u8> {
    let mut mask = 0u8;
    for line in lines {
        for token in split_list(line) {
            let token = trim_ows(token);
            mask |= if is(token, "accept-encoding") {
                VARY_ACCEPT_ENCODING
            } else if is(token, "referer") {
                VARY_REFERER
            } else if is(token, "origin") {
                VARY_ORIGIN
            } else {
                return None;
            };
        }
    }
    Some(mask)
}

/// The request's values for the three supported headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Variants {
    accept_encoding: Vec<u8>,
    referer: Option<Vec<u8>>,
    origin: Option<Vec<u8>>,
}

impl Variants {
    /// `referer` and `origin` must each appear at most once. Callers check that first.
    pub(crate) fn new(
        accept_encoding: &[&[u8]],
        referer: Option<&[u8]>,
        origin: Option<&[u8]>,
    ) -> Self {
        Self {
            accept_encoding: normalize_accept_encoding(accept_encoding),
            referer: referer.map(|v| trim_ows(v).to_vec()),
            origin: origin.map(|v| trim_ows(v).to_vec()),
        }
    }

    /// Encodes the values selected by `mask`, in a fixed order. Absent headers and empty
    /// headers encode differently for referer and origin, but accept-encoding is always
    /// present (an absent header normalizes to the empty list).
    pub(crate) fn encode(&self, mask: u8) -> Vec<u8> {
        let mut out = Vec::new();
        if mask & VARY_ACCEPT_ENCODING != 0 {
            push_field(&mut out, &self.accept_encoding);
        }
        if mask & VARY_REFERER != 0 {
            push_optional(&mut out, self.referer.as_deref());
        }
        if mask & VARY_ORIGIN != 0 {
            push_optional(&mut out, self.origin.as_deref());
        }
        out
    }
}

fn push_optional(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            push_field(out, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_differ_when_any_field_differs() {
        let base = resource_key(b"http", b"a.test", b"/x?y=1");
        assert_ne!(base, resource_key(b"https", b"a.test", b"/x?y=1"));
        assert_ne!(base, resource_key(b"http", b"b.test", b"/x?y=1"));
        assert_ne!(base, resource_key(b"http", b"a.test", b"/x?y=2"));
        assert_eq!(base, resource_key(b"HTTP", b"A.TEST", b"/x?y=1"));
    }

    #[test]
    fn length_prefixes_keep_host_and_target_apart() {
        assert_ne!(
            resource_key(b"http", b"ab", b"/c"),
            resource_key(b"http", b"a", b"b/c")
        );
    }

    #[test]
    fn a_key_reads_back_and_nothing_else_does() {
        let view = RequestView { method: b"GET", scheme: b"http", host: b"a.test", target: b"/x", scope: b"s", version_at_least_1_1: true, has_body: false, headers: &[] };
        let primary = Primary::of(&view);
        assert_eq!(Primary::read(&primary.key), Some(primary.clone()));
        assert_eq!([primary.resource(), primary.scope()].concat(), primary.key);
        let part = primary.part("4194304 7");
        assert_eq!(Primary::read(&part.key), Some(part.clone()));
        assert!(part.resource() == primary.resource() && part.scope() != primary.scope() && part != primary.part("4194304 8"));
        assert_eq!((part.whole(), primary.whole()), (primary.clone(), primary.clone()));
        for bad in [&primary.key[1..], &primary.key[..primary.key.len() - 1], &[&primary.key[..], b"x"].concat(), b"", &[0xff; 40]] {
            assert_eq!(Primary::read(bad), None);
        }
    }

    #[test]
    fn parse_vary_accepts_only_the_supported_names() {
        assert_eq!(
            parse_vary(&[b"Accept-Encoding, Referer"]),
            Some(VARY_ACCEPT_ENCODING | VARY_REFERER)
        );
        assert_eq!(parse_vary(&[b"origin"]), Some(VARY_ORIGIN));
        assert_eq!(parse_vary(&[b""]), Some(0));
        assert_eq!(parse_vary(&[b"user-agent"]), None);
        assert_eq!(parse_vary(&[b"accept-encoding, *"]), None);
    }

    #[test]
    fn variants_encode_only_the_selected_headers() {
        let v = Variants::new(&[b"br,gzip"], Some(b"https://a.test/"), None);
        assert_eq!(v.encode(0), Vec::<u8>::new());
        let absent_origin = Variants::new(&[b"br,gzip"], None, None);
        assert_ne!(
            v.encode(VARY_REFERER | VARY_ORIGIN),
            absent_origin.encode(VARY_REFERER | VARY_ORIGIN)
        );
        let other_order = Variants::new(&[b"gzip, br"], Some(b"https://a.test/"), None);
        assert_eq!(
            v.encode(VARY_ACCEPT_ENCODING),
            other_order.encode(VARY_ACCEPT_ENCODING)
        );
    }
}
