//! HAProxy's "encoded integer": the variable-length integer of the peers protocol.
//!
//! Mirrors `encode_varint` (`include/haproxy/intops.h`) and `intdecode` (`src/peers.c`).
//! Values below 240 are one byte. Larger values take a first byte `0xf0 | low nibble`, then
//! 7-bit groups, each with bit 7 set while more groups follow. Decoding adds each byte
//! unmasked (bit 7 included) at shift 4, 11, 18, ..., exactly as `intdecode` does. A byte
//! whose shift would reach 64, a byte with bits above bit 63, or a sum that wraps is rejected:
//! no valid encoding of a u64 has them.

use crate::error::Error;

/// Appends the encoded form of `v` to `out` (1 to 10 bytes).
pub fn encode_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 240 {
        out.push(v as u8);
        return;
    }
    out.push((v as u8) | 0xf0);
    v = (v - 240) >> 4;
    while v >= 128 {
        out.push((v as u8) | 0x80);
        v = (v - 128) >> 7;
    }
    out.push(v as u8);
}

/// Decodes one encoded integer from the front of `buf`. Returns the value and the number of
/// bytes it occupied.
///
/// `Err(Truncated)` means more bytes are needed. `Err(Overflow)` means the encoding is
/// longer than 10 bytes, which no valid sender produces.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), Error> {
    let first = *buf.first().ok_or(Error::Truncated)?;
    let mut value = u64::from(first);
    if first < 0xf0 {
        return Ok((value, 1));
    }
    let mut shift: u32 = 4;
    let mut pos = 1;
    loop {
        let byte = *buf.get(pos).ok_or(Error::Truncated)?;
        if shift >= 64 {
            return Err(Error::Overflow);
        }
        // The bits of a byte that would pass bit 63, and a sum that wraps, are no valid value.
        let part = u64::from(byte) << shift;
        if part >> shift != u64::from(byte) {
            return Err(Error::Overflow);
        }
        value = value.checked_add(part).ok_or(Error::Overflow)?;
        shift += 7;
        pos += 1;
        if byte < 0x80 {
            return Ok((value, pos));
        }
    }
}
