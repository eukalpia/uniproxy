//! The 32-bit hash behind `base32` and `url32`.
//!
//! The spec (configuration.txt, 7.3.6) says `base32` equals `base,sdbm(1)`: SDBM over the
//! bytes, then a "4-byte full avalanche" step. The avalanche function is not written in the
//! doc. This crate uses the public-domain 32-bit integer mix attributed to Thomas Wang
//! (shift-add-xor rounds). The result is stable inside this crate, but it has not been
//! checked against HAProxy's own values; compare before relying on these numbers for
//! interoperability (for example, with stick tables shared with another process).

/// SDBM over the concatenation of `parts`, followed by the avalanche mix.
///
/// Hashing `[host, path]` gives the same value as hashing their concatenation, so callers
/// can avoid building the string.
pub(super) fn sdbm_avalanche<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u32 {
    let mut h: u32 = 0;
    for part in parts {
        for &c in part {
            h = u32::from(c)
                .wrapping_add(h.wrapping_shl(6))
                .wrapping_add(h.wrapping_shl(16))
                .wrapping_sub(h);
        }
    }
    avalanche(h)
}

fn avalanche(mut a: u32) -> u32 {
    a = a.wrapping_add(0x7ed5_5d16).wrapping_add(a.wrapping_shl(12));
    a = (a ^ 0xc761_c23c) ^ (a >> 19);
    a = a.wrapping_add(0x1656_67b1).wrapping_add(a.wrapping_shl(5));
    a = a.wrapping_add(0xd3a2_646c) ^ a.wrapping_shl(9);
    a = a.wrapping_add(0xfd70_46c5).wrapping_add(a.wrapping_shl(3));
    (a ^ 0xb55a_4f09) ^ (a >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_hash_like_their_concatenation() {
        let whole = sdbm_avalanche([&b"example.com/a/b"[..]]);
        let split = sdbm_avalanche([&b"example.com"[..], &b"/a/b"[..]]);
        assert_eq!(whole, split);
    }

    #[test]
    fn empty_input_is_the_avalanche_of_zero() {
        assert_eq!(sdbm_avalanche(std::iter::empty()), avalanche(0));
    }
}
