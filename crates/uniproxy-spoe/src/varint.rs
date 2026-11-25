//! The SPOP varint, which is HAProxy's "peers" encoding (SPOE.txt 3.1, `encode_varint` and
//! `decode_varint` in `include/haproxy/intops.h`).
//!
//! A value below 240 is one byte. Otherwise the first byte is `0xF0 | (value & 0x0F)` and the
//! rest of the value is written as base-128 digits, each with bit 7 set except the last one.
//! Decoding adds each byte, bit 7 included, shifted by 4, 11, 18, ... bits. A u64 needs at most
//! ten bytes: the ninth continuation byte sits at shift 60 and may only hold 0x0..=0xF.

use crate::error::Error;

/// Appends the varint encoding of `value` to `out`.
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 240 {
        out.push(value as u8);
        return;
    }
    out.push((value as u8) | 0xF0);
    let mut i = (value - 240) >> 4;
    while i >= 128 {
        out.push((i as u8) | 0x80);
        i = (i - 128) >> 7;
    }
    out.push(i as u8);
}

/// Decodes one varint at the start of `input`. Returns the value and the number of bytes used.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    let mut value = u64::from(first);
    if first < 240 {
        return Ok((value, 1));
    }
    let mut shift: u32 = 4;
    for (idx, &byte) in input.iter().enumerate().skip(1) {
        // At shift 60 only four bits fit in a u64.
        if shift > 56 && (u64::from(byte) >> (64 - shift)) != 0 {
            return Err(Error::Malformed("varint overflows 64 bits"));
        }
        value = value
            .checked_add(u64::from(byte) << shift)
            .ok_or(Error::Malformed("varint overflows 64 bits"))?;
        if byte < 128 {
            return Ok((value, idx + 1));
        }
        shift += 7;
        if shift > 60 {
            return Err(Error::Malformed("varint longer than 10 bytes"));
        }
    }
    Err(Error::Truncated)
}
