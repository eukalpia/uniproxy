//! `set-headers-bin`, `add-headers-bin`, `del-headers-bin`: fields given as one binary block, the
//! form of `req.hdrs_bin` (SPOE varints: a length, the name, a length, the value; an empty name
//! and an empty value end the block).
//!
//! The block comes from a rule, so it is checked as input: a name that is not a token, a value
//! with control bytes (encoded as `set-header` encodes them), too many fields or too large ones
//! answer 500 and write nothing. A field whose name frames the message is skipped, as HAProxy does.

use uniproxy_acl::ctx::Ctx;

use super::headers::pattern_matches;
use super::is_token;
use crate::edits::Edits;
use crate::logfmt::put_safe;
use crate::rule::NameKind;

/// Fields in one block, and in the list of a message after a block was added to it. The default
/// of `tune.http.maxhdr`.
pub(super) const MAX_FIELDS: usize = 101;

/// The bytes of one name and value together: the default of `limits.max_header`.
const MAX_FIELD_BYTES: usize = 16 * 1024;

/// The names that a rule may not write (HAProxy `is_immutable_header`).
const IMMUTABLE: &[&str] = &[
    "expect",
    "trailer",
    "upgrade",
    "connection",
    "keep-alive",
    "content-length",
    "proxy-connection",
    "transfer-encoding",
    "proxy-authenticate",
    "proxy-authorization",
];

/// A block that is not well formed, or a field that is not allowed.
#[derive(Debug)]
pub(super) struct Malformed;

pub(crate) fn is_immutable(name: &[u8]) -> bool {
    IMMUTABLE.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
}

/// Decodes the varint at the front of `buf`, as HAProxy's `decode_varint`: one byte below 240;
/// otherwise the low 4 bits and then 7 bits per byte, the last of nine bytes being at most 0xf.
fn varint(buf: &mut &[u8]) -> Option<u64> {
    let (&first, rest) = buf.split_first()?;
    *buf = rest;
    let mut value = u64::from(first);
    if first < 240 {
        return Some(value);
    }
    let mut shift = 4u32;
    while shift < 60 {
        let (&b, rest) = buf.split_first()?;
        *buf = rest;
        value = value.checked_add(u64::from(b) << shift)?;
        if b < 128 {
            return Some(value);
        }
        shift += 7;
    }
    let (&last, rest) = buf.split_first()?;
    if last > 0xf {
        return None;
    }
    *buf = rest;
    value.checked_add(u64::from(last) << 60)
}

/// `len` bytes from the front of `buf`.
fn take<'a>(buf: &mut &'a [u8], len: u64) -> Option<&'a [u8]> {
    let len = usize::try_from(len).ok()?;
    if len > buf.len() {
        return None;
    }
    let (head, rest) = buf.split_at(len);
    *buf = rest;
    Some(head)
}

/// A field: its name and its value.
type Field<'a> = (&'a [u8], &'a [u8]);

/// The fields of a block, up to its end marker. Bytes after the marker are not read, as in HAProxy.
fn fields(block: &[u8]) -> Result<Vec<Field<'_>>, Malformed> {
    let mut rest = block;
    let mut out = Vec::new();
    loop {
        // A block without its end marker is cut short.
        if rest.is_empty() {
            return Err(Malformed);
        }
        let name_len = varint(&mut rest).ok_or(Malformed)?;
        if name_len == 0 {
            return match varint(&mut rest) {
                Some(0) => Ok(out),
                _ => Err(Malformed),
            };
        }
        let name = take(&mut rest, name_len).ok_or(Malformed)?;
        let value_len = varint(&mut rest).ok_or(Malformed)?;
        let value = take(&mut rest, value_len).ok_or(Malformed)?;
        if out.len() == MAX_FIELDS || name.len() + value.len() > MAX_FIELD_BYTES || !is_token(name) {
            return Err(Malformed);
        }
        out.push((name, value));
    }
}

/// `set-headers-bin` (`set`) and `add-headers-bin`. A field is taken when `prefix` is absent or
/// the name starts with it (case as written, as HAProxy's `istmatch`). With `set`, each name
/// taken replaces the fields of that name already in the list, once, so a block that names a
/// header twice keeps both values. Only `Host` is one in any case: the last of the block. Nothing is
/// written when the block is refused.
pub(super) fn set_or_add(
    edits: &mut Edits,
    response: bool,
    ctx: &dyn Ctx,
    block: &[u8],
    prefix: Option<&[u8]>,
    set: bool,
) -> Result<(), Malformed> {
    let mut taken: Vec<(&[u8], Vec<u8>)> = Vec::new();
    for (name, value) in fields(block)? {
        if prefix.is_some_and(|p| !name.starts_with(p)) || is_immutable(name) {
            continue;
        }
        let mut escaped = Vec::with_capacity(value.len());
        put_safe(&mut escaped, value);
        if !response && name.eq_ignore_ascii_case(b"host") {
            if !crate::uri::is_valid_host(&escaped) {
                return Err(Malformed);
            }
            taken.retain(|(n, _)| !n.eq_ignore_ascii_case(b"host"));
        }
        taken.push((name, escaped));
    }
    let mut replaced: Vec<&[u8]> = Vec::new();
    for (name, _) in &taken {
        let replaces = set || (!response && name.eq_ignore_ascii_case(b"host"));
        if replaces && !replaced.iter().any(|r| r.eq_ignore_ascii_case(name)) {
            replaced.push(name);
        }
    }
    let list = edits.headers_mut(response, ctx);
    let kept = list
        .iter()
        .filter(|(n, _)| !replaced.iter().any(|r| n.eq_ignore_ascii_case(r)))
        .count();
    if kept + taken.len() > MAX_FIELDS {
        return Err(Malformed);
    }
    list.retain(|(n, _)| !replaced.iter().any(|r| n.eq_ignore_ascii_case(r)));
    for (name, value) in &taken {
        list.push((name.to_vec(), value.clone()));
    }
    if !response {
        for (name, _) in &taken {
            edits.note_written(name);
        }
    }
    Ok(())
}

/// `del-headers-bin`: every field whose name matches one of the names of the block, by `kind`.
/// A name that frames the message is not a pattern here either.
pub(super) fn delete(
    edits: &mut Edits,
    response: bool,
    ctx: &dyn Ctx,
    block: &[u8],
    kind: NameKind,
) -> Result<(), Malformed> {
    let patterns: Vec<&[u8]> = fields(block)?
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !is_immutable(name))
        .collect();
    edits
        .headers_mut(response, ctx)
        .retain(|(n, _)| !patterns.iter().any(|p| pattern_matches(kind, p, n)));
    Ok(())
}
