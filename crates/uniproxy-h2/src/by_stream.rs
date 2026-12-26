//! Tables of the streams of a connection. Every frame and every piece of an answer looks one up.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// What a connection keeps for each stream, by the number of the stream. The hash is a cheap one that a
/// peer can foresee: it chooses the numbers, but the limit of open streams bounds what they can do to it.
pub type ByStream<K, V> = HashMap<K, V, BuildHasherDefault<StreamHasher>>;

/// The hash of [`ByStream`], for keys that are one number.
#[derive(Default)]
pub struct StreamHasher(u64);

impl Hasher for StreamHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|b| self.write_u64(u64::from(*b)));
    }

    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        // (The table takes its upper and its lower bits.)
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_in_a_row_spread_over_the_table() {
        let hash = |n: u64| {
            let mut h = StreamHasher::default();
            h.write_u64(n);
            h.finish()
        };
        // As the streams of HTTP/2 and of HTTP/3 are numbered.
        for step in [2, 4] {
            let places: std::collections::HashSet<_> = (0..128).map(|i| hash(1 + i * step) % 256).collect();
            assert!(places.len() > 80, "step {step}: {}", places.len());
        }
        let mut table = ByStream::default();
        (0..1000u32).for_each(|n| _ = table.insert(n, n));
        assert!((0..1000).all(|n| table[&n] == n));
    }
}
