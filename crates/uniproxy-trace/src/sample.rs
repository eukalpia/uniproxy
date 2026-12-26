//! Which traces are recorded.

/// A share of the traces, in millionths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ratio(u32);

impl Ratio {
    pub const NEVER: Ratio = Ratio(0);
    pub const ALWAYS: Ratio = Ratio(1_000_000);

    /// `millionths` above a million is all.
    pub fn millionths(millionths: u32) -> Ratio {
        Ratio(millionths.min(Self::ALWAYS.0))
    }

    /// Whether the trace that drew `roll`, an even random number, is one of the share. The same
    /// draw is in every larger share.
    pub fn takes(self, roll: u32) -> bool {
        (u64::from(roll) * 1_000_000) >> 32 < u64::from(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ends_and_the_middle() {
        for roll in [0, 1, u32::MAX / 2, u32::MAX] {
            assert!(!Ratio::NEVER.takes(roll));
            assert!(Ratio::ALWAYS.takes(roll));
        }
        let tenth = Ratio::millionths(100_000);
        assert!(tenth.takes(0));
        assert!(tenth.takes(429_000_000));
        assert!(!tenth.takes(430_000_000));
        assert!(!tenth.takes(u32::MAX));
        assert_eq!(Ratio::millionths(u32::MAX), Ratio::ALWAYS);
    }
}
