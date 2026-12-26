//! Connection-level helpers over parsed header fields.

use crate::Header;
use crate::lex::{eq_ci, list_elements};

/// Flags collected from the `Connection` header fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnFlags {
    /// `close` was listed.
    pub close: bool,
    /// `keep-alive` was listed.
    pub keep_alive: bool,
    /// `upgrade` was listed.
    pub upgrade: bool,
    /// Something else was listed: the names of fields that are for this connection only.
    pub others: bool,
}

impl ConnFlags {
    /// Adds what the value of one more `Connection` field lists. Matching is case-insensitive.
    pub fn add(&mut self, value: &[u8]) {
        for token in list_elements(value) {
            if eq_ci(token, "close") {
                self.close = true;
            } else if eq_ci(token, "keep-alive") {
                self.keep_alive = true;
            } else if eq_ci(token, "upgrade") {
                self.upgrade = true;
            } else {
                self.others = true;
            }
        }
    }
}

/// Collects `close`, `keep-alive`, and `upgrade` from all `Connection` fields.
///
/// Several fields are merged.
#[must_use]
pub fn connection_tokens(headers: &[Header<'_>]) -> ConnFlags {
    let mut flags = ConnFlags::default();
    for header in headers.iter().filter(|h| eq_ci(h.name, "connection")) {
        flags.add(header.value);
    }
    flags
}

/// True for the hop-by-hop field names of RFC 9110 section 7.6.1, plus `Proxy-Connection`.
///
/// This does not include names listed inside a `Connection` field. Use
/// [`connection_tokens`] and the field values to find those.
#[must_use]
pub fn is_hop_by_hop(name: &[u8]) -> bool {
    match name.len() {
        2 => eq_ci(name, "te"),
        7 => eq_ci(name, "trailer") || eq_ci(name, "upgrade"),
        10 => eq_ci(name, "connection") || eq_ci(name, "keep-alive"),
        16 => eq_ci(name, "proxy-connection"),
        17 => eq_ci(name, "transfer-encoding"),
        _ => false,
    }
}

/// True when an `Expect` field lists `100-continue` (case-insensitive).
#[must_use]
pub fn expects_continue(headers: &[Header<'_>]) -> bool {
    headers
        .iter()
        .filter(|h| eq_ci(h.name, "expect"))
        .any(|h| list_elements(h.value).any(|token| eq_ci(token, "100-continue")))
}

/// True for fields that must not be taken from a trailer section and passed on (RFC 9110
/// 6.5.1): framing, routing, authentication, what the body is, and caching. A receiver that
/// merges trailers into the head would let a server, or a client, set them behind every check.
#[must_use]
pub fn is_forbidden_trailer(name: &[u8]) -> bool {
    const NAMES: [&str; 27] = [
        "content-length",
        "host",
        "authorization",
        "proxy-authorization",
        "www-authenticate",
        "proxy-authenticate",
        "proxy-authentication-info",
        "authentication-info",
        "cookie",
        "set-cookie",
        "content-encoding",
        "content-type",
        "content-range",
        "content-disposition",
        "content-security-policy",
        "cache-control",
        "expires",
        "age",
        "vary",
        "location",
        "expect",
        "range",
        "forwarded",
        "via",
        "strict-transport-security",
        "max-forwards",
        "x-real-ip",
    ];
    let starts = |prefix: &[u8]| name.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix));
    is_hop_by_hop(name)
        || starts(b"x-forwarded-")
        || starts(b"access-control-")
        || starts(b"if-")
        || NAMES.iter().any(|candidate| eq_ci(name, candidate))
}
