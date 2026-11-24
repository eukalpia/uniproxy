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
}

/// Collects `close`, `keep-alive`, and `upgrade` from all `Connection` fields.
///
/// Matching is case-insensitive. Unknown tokens are ignored. Several fields are merged.
#[must_use]
pub fn connection_tokens(headers: &[Header<'_>]) -> ConnFlags {
    let mut flags = ConnFlags::default();
    for header in headers.iter().filter(|h| eq_ci(h.name, "connection")) {
        for token in list_elements(header.value) {
            if eq_ci(token, "close") {
                flags.close = true;
            } else if eq_ci(token, "keep-alive") {
                flags.keep_alive = true;
            } else if eq_ci(token, "upgrade") {
                flags.upgrade = true;
            }
        }
    }
    flags
}

/// True for the hop-by-hop field names of RFC 9110 section 7.6.1, plus `Proxy-Connection`.
///
/// This does not include names listed inside a `Connection` field. Use
/// [`connection_tokens`] and the field values to find those.
#[must_use]
pub fn is_hop_by_hop(name: &[u8]) -> bool {
    const NAMES: [&str; 7] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    NAMES.iter().any(|candidate| eq_ci(name, candidate))
}

/// True when an `Expect` field lists `100-continue` (case-insensitive).
#[must_use]
pub fn expects_continue(headers: &[Header<'_>]) -> bool {
    headers
        .iter()
        .filter(|h| eq_ci(h.name, "expect"))
        .any(|h| list_elements(h.value).any(|token| eq_ci(token, "100-continue")))
}
