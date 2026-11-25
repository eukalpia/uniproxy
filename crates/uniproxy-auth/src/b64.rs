//! Strict base64 (RFC 4648 section 4) for the Basic credentials.
//!
//! Rejected: any byte outside the standard alphabet (including whitespace and the URL-safe
//! `-` and `_`), a length that is not a multiple of four (padding is required), padding that is
//! not at the very end, and padding whose unused bits are not zero (non-canonical encodings).

/// Largest encoded length whose decoding is at most 4096 bytes.
pub(crate) const MAX_ENCODED_LEN: usize = 5464;
/// Largest decoded credential blob we accept.
pub(crate) const MAX_DECODED_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    Malformed,
    TooLong,
}

fn sextet(b: u8) -> Result<u8, DecodeError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(DecodeError::Malformed),
    }
}

pub(crate) fn decode_strict(input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if input.len() > MAX_ENCODED_LEN {
        return Err(DecodeError::TooLong);
    }
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Err(DecodeError::Malformed);
    }
    let (quad_list, _) = input.as_chunks::<4>();
    let quads = quad_list.len();
    let mut out = Vec::with_capacity(quads * 3);
    for (index, quad) in quad_list.iter().enumerate() {
        let pad = match (quad[2], quad[3]) {
            (b'=', b'=') => 2,
            (_, b'=') => 1,
            _ => 0,
        };
        // Padding is only legal at the end of the final quad.
        if pad > 0 && index + 1 != quads {
            return Err(DecodeError::Malformed);
        }
        let mut v = [0u8; 4];
        for (slot, &byte) in v.iter_mut().zip(quad.iter()).take(4 - pad) {
            *slot = sextet(byte)?;
        }
        match pad {
            0 => {
                out.push((v[0] << 2) | (v[1] >> 4));
                out.push((v[1] << 4) | (v[2] >> 2));
                out.push((v[2] << 6) | v[3]);
            }
            1 => {
                if v[2] & 0b11 != 0 {
                    return Err(DecodeError::Malformed);
                }
                out.push((v[0] << 2) | (v[1] >> 4));
                out.push((v[1] << 4) | (v[2] >> 2));
            }
            _ => {
                if v[1] & 0b1111 != 0 {
                    return Err(DecodeError::Malformed);
                }
                out.push((v[0] << 2) | (v[1] >> 4));
            }
        }
    }
    if out.len() > MAX_DECODED_LEN {
        return Err(DecodeError::TooLong);
    }
    Ok(out)
}

/// Standard encoder for test inputs. Not used by the crate's own code paths.
#[cfg(test)]
pub(crate) fn encode_for_tests(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
