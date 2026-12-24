//! Field section decoder (RFC 9204 section 4.5) for a connection without a dynamic table.
//!
//! Any reference to the dynamic table, and any post-base form, is a decompression failure:
//! with a Required Insert Count of 0 there is no entry it could mean (RFC 9204 section 4.5.1.1).
//! Limits are checked while decoding, field by field, so an oversized section is never stored
//! whole.

use uniproxy_h2::Fields;
use uniproxy_h2::hpack::{HpackError, coding};

use super::static_table::entry;

/// Why a field section was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The block is not a valid field section for this connection (RFC 9204 section 6,
    /// QPACK_DECOMPRESSION_FAILED).
    Decompression,
    /// The section is valid but exceeds a limit the caller set.
    TooLarge,
}

/// The bounds of one field section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Sum over fields of name length, value length and 32 (RFC 9114 section 4.2.2).
    pub(crate) max_size: u64,
    /// Fields.
    pub(crate) max_fields: usize,
}

/// Bytes a field costs in the size of the list, beyond its name and value.
const FIELD_OVERHEAD: u64 = 32;

/// Decodes one field section into `out`, which must be empty. On error `out` holds a part
/// that the caller must drop.
pub(crate) fn decode_section(
    block: &[u8],
    limits: Limits,
    out: &mut Fields,
) -> Result<(), DecodeError> {
    let mut pos = 0usize;
    // Required Insert Count: must be 0 (4.5.1.1). A sign bit of 1 with no entries is invalid
    // (4.5.1.2), and the Delta Base has no meaning without a table.
    if int(block, &mut pos, 8)? != 0 {
        return Err(DecodeError::Decompression);
    }
    let sign_and_base = *block.get(pos).ok_or(DecodeError::Decompression)?;
    if sign_and_base & 0x80 != 0 {
        return Err(DecodeError::Decompression);
    }
    int(block, &mut pos, 7)?;

    let mut used: u64 = 0;
    // Where they are decoded, one after the other.
    let (mut literal_name, mut literal) = (Vec::new(), Vec::new());
    while pos < block.len() {
        let b = block[pos];
        let (name, value): (&[u8], &[u8]) = if b & 0x80 != 0 {
            // Indexed (4.5.2): only static entries exist.
            if b & 0x40 == 0 {
                return Err(DecodeError::Decompression);
            }
            static_entry(int(block, &mut pos, 6)?)?
        } else if b & 0x40 != 0 {
            // Literal with name reference (4.5.4): N, then T, then the 4-bit index.
            if b & 0x10 == 0 {
                return Err(DecodeError::Decompression);
            }
            let (n, _) = static_entry(int(block, &mut pos, 4)?)?;
            let budget = budget_after(limits, used, n.len())?;
            string(block, &mut pos, 7, budget, &mut literal)?;
            (n, &literal)
        } else if b & 0x20 != 0 {
            // Literal with literal name (4.5.6): the name has a 3-bit prefix.
            let budget = budget_after(limits, used, 0)?;
            string(block, &mut pos, 3, budget, &mut literal_name)?;
            let budget = budget_after(limits, used, literal_name.len())?;
            string(block, &mut pos, 7, budget, &mut literal)?;
            (&literal_name, &literal)
        } else {
            // 0001 (post-base indexed) and 0000 (post-base name reference), 4.5.3 and 4.5.5.
            return Err(DecodeError::Decompression);
        };

        if out.len() >= limits.max_fields {
            return Err(DecodeError::TooLarge);
        }
        used += name.len() as u64 + value.len() as u64 + FIELD_OVERHEAD;
        if used > limits.max_size {
            return Err(DecodeError::TooLarge);
        }
        out.push(name, value);
    }
    Ok(())
}

/// Bytes the next string of this field may take: the list budget less this field's overhead
/// and the name length already known.
fn budget_after(limits: Limits, used: u64, name_len: usize) -> Result<usize, DecodeError> {
    let left = limits
        .max_size
        .checked_sub(used + FIELD_OVERHEAD + name_len as u64)
        .ok_or(DecodeError::TooLarge)?;
    Ok(usize::try_from(left).unwrap_or(usize::MAX))
}

fn static_entry(index: usize) -> Result<(&'static [u8], &'static [u8]), DecodeError> {
    entry(index).ok_or(DecodeError::Decompression)
}

/// A prefixed integer (RFC 7541 section 5.1) at `pos`.
fn int(block: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, DecodeError> {
    // Every integer error (truncated, too large) is a decompression failure.
    coding::decode_int(block, pos, prefix).map_err(|_: HpackError| DecodeError::Decompression)
}

/// A string literal with an N-bit prefix (RFC 9204 section 4.1.2). Its H flag is the bit just
/// above the prefix. `max` is the most bytes it may decode to. `out` holds nothing else afterwards.
fn string(
    block: &[u8],
    pos: &mut usize,
    prefix: u8,
    max: usize,
    out: &mut Vec<u8>,
) -> Result<(), DecodeError> {
    let huffman = block.get(*pos).ok_or(DecodeError::Decompression)? & (1 << prefix) != 0;
    let len = int(block, pos, prefix)?;
    let raw = block
        .get(*pos..)
        .and_then(|rest| rest.get(..len))
        .ok_or(DecodeError::Decompression)?;
    *pos += len;
    out.clear();
    if huffman {
        coding::huffman_decode(raw, out, max).map_err(|e| match e {
            coding::DecodeFailure::TooLarge => DecodeError::TooLarge,
            coding::DecodeFailure::Invalid => DecodeError::Decompression,
        })?;
    } else if raw.len() > max {
        return Err(DecodeError::TooLarge);
    } else {
        out.extend_from_slice(raw);
    }
    Ok(())
}
