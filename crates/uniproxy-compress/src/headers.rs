//! Response header edits for a response that is about to be compressed.

use crate::Algo;
use crate::negotiate::{Header, values};
use crate::policy::trim_ows;

/// One edit to the response header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderEdit {
    /// Remove every field with this name.
    Remove(&'static str),
    /// Replace every field with this name by one field with this value.
    Set(&'static str, Vec<u8>),
    /// Add a new field line with this name. Several lines of one field combine in HTTP
    /// (RFC 9110 5.3), so this is the same as merging into the existing value.
    Append(&'static str, &'static str),
}

/// The edits that turn an eligible response into a compressed one.
///
/// Assumes `negotiate` accepted the response. For a response it refused, the edits are not
/// meaningful:
///
/// * `Content-Encoding` is set to the coding.
/// * `Content-Length` is removed, if present. The compressed length is unknown in advance.
/// * `Transfer-Encoding: chunked` is appended, if the response has no transfer coding, so
///   the framing stays valid without a length.
/// * A strong `ETag` becomes weak (RFC 9110 8.8.1: the bytes change with the coding).
/// * `Vary: Accept-Encoding` is appended unless `Vary` already lists it or is `*`.
/// * `Accept-Ranges` is removed, if present. Range offsets refer to the uncoded body, and
///   the coded stream has different offsets, so advertising ranges would be wrong.
/// * `Content-MD5`, `Content-Digest`, `Repr-Digest` and `Digest` are removed, if present. They are
///   checksums of the uncoded body.
pub fn response_header_edits(algo: Algo, headers: &[Header<'_>]) -> Vec<HeaderEdit> {
    let mut edits = vec![HeaderEdit::Set(
        "Content-Encoding",
        algo.token().as_bytes().to_vec(),
    )];
    if values(headers, b"content-length").next().is_some() {
        edits.push(HeaderEdit::Remove("Content-Length"));
    }
    if values(headers, b"transfer-encoding").next().is_none() {
        edits.push(HeaderEdit::Append("Transfer-Encoding", "chunked"));
    }
    if let Some(tag) = values(headers, b"etag").next()
        && tag.first() == Some(&b'"')
    {
        let mut weak = b"W/".to_vec();
        weak.extend_from_slice(tag);
        edits.push(HeaderEdit::Set("ETag", weak));
    }
    if values(headers, b"accept-ranges").next().is_some() {
        // Byte offsets of the origin's representation do not apply to the coded stream.
        edits.push(HeaderEdit::Remove("Accept-Ranges"));
    }
    for name in ["Content-MD5", "Content-Digest", "Repr-Digest", "Digest"] {
        if values(headers, name.as_bytes()).next().is_some() {
            edits.push(HeaderEdit::Remove(name));
        }
    }
    if !vary_covers_accept_encoding(headers) {
        edits.push(HeaderEdit::Append("Vary", "Accept-Encoding"));
    }
    edits
}

/// `Vary` already lists `Accept-Encoding` (in any line, any position), or it is `*`.
fn vary_covers_accept_encoding(headers: &[Header<'_>]) -> bool {
    values(headers, b"vary")
        .flat_map(|v| v.split(|&b| b == b','))
        .map(trim_ows)
        .any(|t| t == b"*" || t.eq_ignore_ascii_case(b"accept-encoding"))
}
