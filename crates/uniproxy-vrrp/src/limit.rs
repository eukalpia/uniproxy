//! Bounds for what packets cause: whoever floods the network costs a small part of one CPU, and a few
//! lines of the log.

use std::time::{Duration, Instant};

/// How many packets are read from one socket. The protocol has 255 ids and no shorter interval than a
/// hundredth of a second, so all the routers that there can be are heard. What comes beyond that waits in
/// the kernel, which throws away what it has no room for.
#[derive(Debug)]
pub struct Intake {
    began: Instant,
    left: u32,
}

impl Intake {
    pub const WINDOW: Duration = Duration::from_millis(10);
    pub const MOST: u32 = 256;

    pub fn new(now: Instant) -> Intake {
        Intake { began: now, left: Intake::MOST }
    }

    /// Whether one more packet may be read now.
    pub fn take(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.began) >= Intake::WINDOW {
            *self = Intake::new(now);
        }
        let may = self.left > 0;
        self.left = self.left.saturating_sub(1);
        may
    }

    /// `Some`: until then nothing is read, and there is no use in waiting for packets.
    pub fn closed_until(&self, now: Instant) -> Option<Instant> {
        let opens = self.began + Intake::WINDOW;
        (self.left == 0 && now < opens).then_some(opens)
    }
}

/// A line of the log that would come again and again: it is told once a minute, with how often it was not.
#[derive(Debug, Default)]
pub struct Seldom {
    told: Option<Instant>,
    untold: u64,
}

impl Seldom {
    pub const EVERY: Duration = Duration::from_secs(60);

    /// `Some`: it is time to tell it, and so many have not been told since the last time.
    pub fn may(&mut self, now: Instant) -> Option<u64> {
        if self.told.is_some_and(|told| now.saturating_duration_since(told) < Seldom::EVERY) {
            self.untold += 1;
            return None;
        }
        self.told = Some(now);
        Some(std::mem::take(&mut self.untold))
    }
}

/// Lines that are all worth telling, unless there are too many: a few at once, and then one from time
/// to time.
#[derive(Debug)]
pub struct Few {
    left: u32,
    /// When the next one is given back.
    refill: Instant,
    untold: u64,
}

impl Few {
    pub const AT_ONCE: u32 = 20;
    pub const ONE_PER: Duration = Duration::from_secs(5);

    pub fn new(now: Instant) -> Few {
        Few { left: Few::AT_ONCE, refill: now, untold: 0 }
    }

    /// As [`Seldom::may`].
    pub fn may(&mut self, now: Instant) -> Option<u64> {
        let back = now.saturating_duration_since(self.refill).as_nanos() / Few::ONE_PER.as_nanos();
        if back >= u128::from(Few::AT_ONCE - self.left) {
            (self.left, self.refill) = (Few::AT_ONCE, now);
        } else {
            // (Less than AT_ONCE.)
            self.left += back as u32;
            self.refill += Few::ONE_PER * back as u32;
        }
        if self.left == 0 {
            self.untold += 1;
            return None;
        }
        self.left -= 1;
        Some(std::mem::take(&mut self.untold))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_is_read_at_a_bounded_pace() {
        let start = Instant::now();
        let mut intake = Intake::new(start);
        // Ten packets in each microsecond of a second.
        let read = (0..1_000_000).map(|us| start + Duration::from_micros(us)).flat_map(|at| [at; 10]).filter(|at| intake.take(*at)).count();
        assert_eq!(read, 100 * Intake::MOST as usize);
    }

    /// 255 routers of one network, each of which speaks as often as the protocol allows.
    #[test]
    fn all_the_routers_that_there_can_be_are_heard() {
        let start = Instant::now();
        let mut intake = Intake::new(start);
        for round in 0..1000 {
            let at = start + Duration::from_millis(10) * round;
            assert!((0..255).all(|_| intake.take(at)), "round {round}");
        }
    }

    #[test]
    fn whoever_has_read_enough_knows_how_long_to_wait() {
        let start = Instant::now();
        let mut intake = Intake::new(start);
        assert_eq!(intake.closed_until(start), None);
        while intake.take(start) {}
        assert_eq!(intake.closed_until(start), Some(start + Intake::WINDOW));
        assert_eq!(intake.closed_until(start + Intake::WINDOW), None);
        assert!(intake.take(start + Intake::WINDOW));
    }

    #[test]
    fn a_line_that_repeats_is_told_once_a_minute_with_its_number() {
        let start = Instant::now();
        let mut line = Seldom::default();
        assert_eq!(line.may(start), Some(0));
        assert!((1..60).all(|s| line.may(start + Duration::from_secs(s)).is_none()));
        assert_eq!(line.may(start + Seldom::EVERY), Some(59));
    }

    #[test]
    fn changes_are_all_told_until_there_are_too_many() {
        let start = Instant::now();
        let mut lines = Few::new(start);
        // One in ten seconds, for hours.
        assert!((0..1000).all(|n| lines.may(start + Duration::from_secs(10 * n)) == Some(0)));
        // A hundred in each second of a minute.
        let start = start + Duration::from_secs(10_000);
        let told = (0..6000).filter_map(|n| lines.may(start + Duration::from_millis(10 * n))).count();
        assert_eq!(told, 20 + 11, "as many as at once, and one in five seconds");
        assert_eq!(lines.may(start + Duration::from_secs(66)), Some(499), "since the last one after 55 seconds");
    }
}
