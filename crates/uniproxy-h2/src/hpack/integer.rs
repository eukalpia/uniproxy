//! Integer representation with an N-bit prefix (RFC 7541 section 5.1).

use super::HpackError;

/// Appends `value` with a `prefix_bits`-bit prefix. `high` carries the instruction's pattern bits.
pub(super) fn encode_int(out: &mut Vec<u8>, high: u8, prefix_bits: u8, value: usize) {
    debug_assert!((1..=8).contains(&prefix_bits));
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(high | value as u8);
        return;
    }
    out.push(high | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    out.push(rest as u8);
}

/// Reads an integer starting at `buf[*pos]`, advancing `pos`. Values above `u32::MAX` are
/// rejected. Zero-valued continuation bytes are accepted, but at most five bytes are read.
pub(super) fn decode_int(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> Result<usize, HpackError> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let first = *buf.get(*pos).ok_or(HpackError::Truncated)?;
    *pos += 1;
    let max = (1u32 << prefix_bits) - 1;
    let mut value = u32::from(first) & max;
    if value < max {
        return Ok(value as usize);
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(HpackError::Truncated)?;
        *pos += 1;
        let total = u64::from(value) + (u64::from(b & 0x7f) << shift);
        if total > u64::from(u32::MAX) {
            return Err(HpackError::IntegerOverflow);
        }
        value = total as u32;
        if b & 0x80 == 0 {
            return Ok(value as usize);
        }
        shift += 7;
        if shift > 28 {
            return Err(HpackError::IntegerOverflow);
        }
    }
}
