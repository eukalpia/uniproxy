//! Variable-length integers (RFC 9000 section 16), used by HTTP/3 for types, lengths and ids.

use bytes::Buf;

/// The largest value a varint carries: 2^62 - 1.
pub(crate) const MAX: u64 = (1 << 62) - 1;

/// Appends `v` in the shortest form. `v` must not exceed [`MAX`].
pub(crate) fn encode(out: &mut Vec<u8>, v: u64) {
    debug_assert!(v <= MAX);
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Reads one varint from the front of a byte sequence that arrives in pieces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VarintReader {
    buf: [u8; 8],
    n: usize,
}

impl VarintReader {
    /// Takes bytes from the front of `input` until the varint is complete. Returns `None`
    /// when the input ends first; the reader keeps what it took.
    pub(crate) fn read(&mut self, input: &mut impl Buf) -> Option<u64> {
        while input.has_remaining() {
            self.buf[self.n] = input.get_u8();
            self.n += 1;
            let len = 1usize << (self.buf[0] >> 6);
            if self.n == len {
                let mut v = u64::from(self.buf[0] & 0x3f);
                for &x in &self.buf[1..len] {
                    v = (v << 8) | u64::from(x);
                }
                *self = Self::default();
                return Some(v);
            }
        }
        None
    }

    /// Whether some bytes of a varint were taken and the rest is still awaited.
    pub(crate) fn in_progress(&self) -> bool {
        self.n != 0
    }
}

/// Reads one varint from the start of `buf`. Returns the value and the bytes used, or `None`
/// when `buf` does not hold a whole varint.
pub(crate) fn decode(buf: &[u8]) -> Option<(u64, usize)> {
    let mut r = VarintReader::default();
    let mut rest = buf;
    let v = r.read(&mut rest)?;
    Some((v, buf.len() - rest.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_appendix_a1_examples() {
        // Section A.1: the four sample encodings.
        assert_eq!(decode(&[0x25]), Some((37, 1)));
        assert_eq!(decode(&[0x40, 0x25]), Some((37, 2)));
        assert_eq!(decode(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(decode(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        assert_eq!(
            decode(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
            Some((151_288_809_941_952_652, 8))
        );
    }

    #[test]
    fn round_trip_at_every_length_boundary() {
        for v in [0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, MAX] {
            let mut out = Vec::new();
            encode(&mut out, v);
            assert_eq!(decode(&out), Some((v, out.len())), "value {v}");
        }
    }

    #[test]
    fn a_varint_in_pieces_is_the_same() {
        let mut out = Vec::new();
        encode(&mut out, 494_878_333);
        let mut r = VarintReader::default();
        let mut got = None;
        for b in &out {
            let mut piece: &[u8] = std::slice::from_ref(b);
            got = r.read(&mut piece).or(got);
        }
        assert_eq!(got, Some(494_878_333));
    }

    #[test]
    fn a_truncated_varint_is_not_a_value() {
        assert_eq!(decode(&[0x40]), None);
        assert_eq!(decode(&[]), None);
    }
}
