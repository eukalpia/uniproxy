//! Deterministic counters: fixed time windows and the glitch counter.

/// Counts events in a fixed window of `window_ms`. The time is passed in, so the
/// counter reads no clock. The window restarts when `now_ms` leaves it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WindowCounter {
    start_ms: u64,
    count: u32,
}

impl WindowCounter {
    /// Counts one event at `now_ms` and returns the count in the current window.
    pub(crate) fn hit(&mut self, now_ms: u64, window_ms: u64) -> u32 {
        if now_ms < self.start_ms || now_ms - self.start_ms >= window_ms {
            self.start_ms = now_ms;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.count
    }
}

#[cfg(test)]
mod tests {
    use super::WindowCounter;

    #[test]
    fn counts_within_window_and_restarts_after_it() {
        let mut c = WindowCounter::default();
        assert_eq!(c.hit(0, 1000), 1);
        assert_eq!(c.hit(999, 1000), 2);
        assert_eq!(c.hit(1000, 1000), 1, "window restarts at its end");
    }

    #[test]
    fn clock_going_backwards_restarts_the_window() {
        let mut c = WindowCounter::default();
        c.hit(5000, 1000);
        assert_eq!(c.hit(10, 1000), 1);
    }
}
