//! The QPACK static table (RFC 9204 Appendix A) and the lookups the encoder needs.
//!
//! The lookup is a hash map built once, not a scan of the 99 entries: the encoder asks for
//! every field of every response.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Entries 0 to 98 of the QPACK static table (RFC 9204 Appendix A), in index order.
pub(crate) const STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),
    (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload"),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'"),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// What the static table has for a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// Name and value are both in the table, at this index.
    Pair(usize),
    /// The name is in the table, at this index (the first with it).
    Name(usize),
    /// Not in the table.
    Miss,
}

struct Index {
    names: HashMap<&'static [u8], usize>,
    pairs: HashMap<(&'static [u8], &'static [u8]), usize>,
}

fn index() -> &'static Index {
    static INDEX: OnceLock<Index> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut names = HashMap::new();
        let mut pairs = HashMap::new();
        for (i, &(name, value)) in STATIC_TABLE.iter().enumerate() {
            names.entry(name).or_insert(i);
            pairs.entry((name, value)).or_insert(i);
        }
        Index { names, pairs }
    })
}

/// Looks a field up in the static table. Names are lowercase, as the caller has checked.
pub(crate) fn find(name: &[u8], value: &[u8]) -> Found {
    let idx = index();
    // The map's key type carries the lifetime of the table; a shorter one is a subtype of it.
    let pairs: &HashMap<(&[u8], &[u8]), usize> = &idx.pairs;
    if let Some(&i) = pairs.get(&(name, value)) {
        return Found::Pair(i);
    }
    match idx.names.get(name) {
        Some(&i) => Found::Name(i),
        None => Found::Miss,
    }
}

/// The entry at `index`, if the table has one.
pub(crate) fn entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    STATIC_TABLE.get(index).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_found_as_a_pair_at_its_own_index() {
        for (i, &(n, v)) in STATIC_TABLE.iter().enumerate() {
            let want = STATIC_TABLE.iter().position(|&e| e == (n, v)).expect("present");
            assert_eq!(find(n, v), Found::Pair(want), "entry {i}");
        }
    }

    #[test]
    fn a_name_with_another_value_is_a_name_hit() {
        assert_eq!(find(b":method", b"PATCH"), Found::Name(15));
        assert_eq!(find(b"x-unknown", b"x"), Found::Miss);
    }

    #[test]
    fn the_table_has_99_entries_with_the_rfc_pairs() {
        assert_eq!(STATIC_TABLE.len(), 99);
        assert_eq!(entry(17), Some((&b":method"[..], &b"GET"[..])));
        assert_eq!(entry(25), Some((&b":status"[..], &b"200"[..])));
        assert_eq!(entry(99), None);
    }
}
