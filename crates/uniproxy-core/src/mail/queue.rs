//! The queue of one mailers section: bounded, and limited in how many mails a minute it takes.
//!
//! A flapping server must not flood the mail servers, so a minute takes `PER_MINUTE` mails at
//! most. A full queue drops its oldest mail: the newest state of the servers matters most.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::message::Outgoing;

/// Mails that wait for their turn.
pub const CAPACITY: usize = 100;
/// Mails accepted in one minute; the rest of that minute is dropped.
pub const PER_MINUTE: u32 = 20;
const MINUTE: Duration = Duration::from_secs(60);

/// What happened to a mail that was offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Queued,
    /// The queue was full: the oldest mail was dropped to make room.
    /// `first`: the first drop since the queue was last below half full.
    QueuedDroppingOldest { first: bool },
    /// The minute's share is used up. `first`: the first refusal of this minute.
    Refused { first: bool },
}

#[derive(Debug, Default)]
pub struct Queue {
    items: VecDeque<Outgoing>,
    dropped: u64,
    full: bool,
    window: Option<(Instant, u32)>,
    refusing: bool,
}

impl Queue {
    pub fn new() -> Queue {
        Queue::default()
    }

    /// Offers a mail at `now`.
    pub fn offer(&mut self, mail: Outgoing, now: Instant) -> Offer {
        let (start, count) = match self.window {
            Some((start, count)) if now.duration_since(start) < MINUTE => (start, count),
            _ => {
                self.refusing = false;
                (now, 0)
            }
        };
        if count >= PER_MINUTE {
            self.window = Some((start, count));
            self.dropped += 1;
            let first = !self.refusing;
            self.refusing = true;
            return Offer::Refused { first };
        }
        self.window = Some((start, count + 1));
        if self.items.len() < CAPACITY {
            self.items.push_back(mail);
            return Offer::Queued;
        }
        self.items.pop_front();
        self.items.push_back(mail);
        self.dropped += 1;
        let first = !self.full;
        self.full = true;
        Offer::QueuedDroppingOldest { first }
    }

    pub fn pop(&mut self) -> Option<Outgoing> {
        let mail = self.items.pop_front();
        if self.items.len() <= CAPACITY / 2 {
            self.full = false;
        }
        mail
    }

    /// Takes every mail that waits, and says how many there were.
    pub fn drain(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        n
    }

    /// Mails dropped so far, by a full queue or a minute's limit.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(n: u64) -> Outgoing {
        Outgoing { from: "p@example.com".into(), to: vec!["o@example.com".into()], hostname: "lb1".into(), when: 0, seq: n, text: n.to_string() }
    }

    /// Offers `n` mails, `PER_MINUTE` in each minute from `t`, so that none is refused by the limit.
    fn fill(q: &mut Queue, from: u64, n: u64, t: Instant) -> Vec<Offer> {
        (from..from + n).map(|i| q.offer(mail(i), t + MINUTE * ((i / u64::from(PER_MINUTE)) as u32))).collect()
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_says_so_once() {
        let mut q = Queue::new();
        let t = Instant::now();
        let first = fill(&mut q, 0, CAPACITY as u64, t);
        assert!(first.iter().all(|o| *o == Offer::Queued));
        let next = (CAPACITY as u64)..(CAPACITY as u64 + 2);
        let at = t + MINUTE * 10;
        assert_eq!(q.offer(mail(next.start), at), Offer::QueuedDroppingOldest { first: true });
        assert_eq!(q.offer(mail(next.end), at), Offer::QueuedDroppingOldest { first: false }, "minute share is 20, not used up");
        assert_eq!(q.dropped(), 2);
        assert_eq!(q.pop().unwrap().text, "2", "the oldest two, 0 and 1, are gone");
    }

    #[test]
    fn a_minute_takes_a_limited_number_of_mails() {
        let mut q = Queue::new();
        let t = Instant::now();
        assert!(fill(&mut q, 0, u64::from(PER_MINUTE), t).iter().all(|o| *o == Offer::Queued));
        assert_eq!(q.offer(mail(100), t), Offer::Refused { first: true });
        assert_eq!(q.offer(mail(101), t + Duration::from_secs(30)), Offer::Refused { first: false });
        assert_eq!(q.dropped(), 2);
        // The next minute starts with a fresh share.
        assert_eq!(q.offer(mail(102), t + MINUTE), Offer::Queued);
    }

    #[test]
    fn popping_below_half_clears_the_full_mark() {
        let mut q = Queue::new();
        let t = Instant::now();
        fill(&mut q, 0, CAPACITY as u64, t);
        let at = t + MINUTE * 10;
        assert_eq!(q.offer(mail(200), at), Offer::QueuedDroppingOldest { first: true });
        assert_eq!(q.offer(mail(201), at), Offer::QueuedDroppingOldest { first: false });
        for _ in 0..=CAPACITY / 2 {
            q.pop();
        }
        // Below half, the next time the queue is full the drop is the first of a run again.
        fill(&mut q, 300, CAPACITY as u64 / 2, at + MINUTE * 3);
        assert_eq!(q.offer(mail(400), at + MINUTE * 30), Offer::Queued);
        assert_eq!(q.offer(mail(401), at + MINUTE * 30), Offer::QueuedDroppingOldest { first: true });
    }

    #[test]
    fn drain_empties_the_queue() {
        let mut q = Queue::new();
        let t = Instant::now();
        q.offer(mail(1), t);
        q.offer(mail(2), t);
        assert_eq!(q.drain(), 2);
        assert!(q.is_empty());
    }
}
