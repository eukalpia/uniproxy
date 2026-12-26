//! The order in which those who wait are served: by the class of their priority, then by when they
//! have come, moved by its offset, and then by their turn (`set-priority-class`,
//! `set-priority-offset`). HAProxy keeps the moment in 20 bits, so that a request that waits for more
//! than eight minutes is taken for the most urgent one; here the clock does not wrap.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use uniproxy_rules::Priority;

use super::queue::Ticket;

/// How long a request waits for a place, and before whom.
#[derive(Debug, Clone, Copy)]
pub struct Stay {
    pub limit: Duration,
    pub priority: Priority,
}

impl From<Duration> for Stay {
    /// As long as `limit`, behind those who are there.
    fn from(limit: Duration) -> Stay {
        Stay { limit, priority: Priority::default() }
    }
}

/// The place in the order. The smallest is the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank {
    class: i16,
    /// In ms.
    at: i64,
    /// No two are the same.
    number: u64,
}

impl Rank {
    /// Behind everybody.
    pub(super) const LAST: Rank = Rank { class: i16::MAX, at: i64::MAX, number: u64::MAX };
}

/// Gives the ranks out, under the lock of the line.
#[derive(Default)]
pub(super) struct Ranks {
    /// How many there have been.
    given: u64,
    /// The latest moment that a thread has seen: the clocks of their loops differ a little, and who
    /// comes later is not to be earlier.
    now_ms: u64,
}

impl Ranks {
    pub(super) fn next(&mut self, priority: Priority, now_ms: u64) -> Rank {
        self.given += 1;
        self.now_ms = self.now_ms.max(now_ms);
        Rank { class: priority.class(), at: self.now_ms as i64 + i64::from(priority.offset_ms()), number: self.given }
    }
}

pub(super) struct Waiter {
    pub rank: Rank,
    /// It has a priority, and so its place may be before others.
    pub overtakes: bool,
    /// It waits for its server whatever the state of that one is (`option persist`).
    pub forced: bool,
    pub ticket: Arc<Ticket>,
}

/// Those who wait for the same.
#[derive(Default)]
pub(super) struct Queue {
    /// Those without a priority have come in the order of their ranks: each goes to the end.
    plain: VecDeque<Waiter>,
    others: BTreeMap<Rank, Waiter>,
}

impl Queue {
    /// An empty queue that stays keeps this much memory, and no more after a long line.
    const KEPT: usize = 1024;

    pub(super) fn of(waiter: Waiter) -> Queue {
        let mut queue = Queue::default();
        queue.push(waiter);
        queue
    }

    pub(super) fn push(&mut self, waiter: Waiter) {
        match waiter.overtakes {
            false => self.plain.push_back(waiter),
            true => drop(self.others.insert(waiter.rank, waiter)),
        }
    }

    pub(super) fn first(&self) -> Option<&Waiter> {
        match (self.plain.front(), self.others.first_key_value()) {
            (Some(plain), Some((rank, other))) => Some(if *rank < plain.rank { other } else { plain }),
            (plain, other) => plain.or(other.map(|(_, waiter)| waiter)),
        }
    }

    pub(super) fn pop(&mut self) -> Option<Waiter> {
        let first = self.first()?.rank;
        if self.plain.front().is_none_or(|w| w.rank != first) {
            return self.others.remove(&first);
        }
        let waiter = self.plain.pop_front();
        if self.plain.is_empty() && self.plain.capacity() > Self::KEPT {
            self.plain = VecDeque::new();
        }
        waiter
    }

    /// Whether it was there.
    pub(super) fn remove(&mut self, rank: Rank) -> bool {
        let at = self.plain.binary_search_by_key(&rank, |w| w.rank);
        at.is_ok_and(|at| self.plain.remove(at).is_some()) || self.others.remove(&rank).is_some()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.others.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Waiter> {
        self.plain.iter().chain(self.others.values())
    }

    /// Sends away all but those who are to stay; their tickets go to `sent`.
    pub(super) fn send_away(&mut self, stays: impl Fn(&Waiter) -> bool, sent: &mut Vec<Arc<Ticket>>) {
        sent.extend(self.iter().filter(|w| !stays(w)).map(|w| w.ticket.clone()));
        self.plain.retain(|w| stays(w));
        self.others.retain(|_, w| stays(w));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rank_goes_by_class_then_by_time_then_by_turn() {
        let mut ranks = Ranks::default();
        let mut next = |class, offset, now| ranks.next(Priority::new(class, offset), now);
        let first = next(0, 0, 1000);
        assert!(first < next(0, 0, 1000), "the same moment: by turn");
        assert!(first < next(0, 0, 900), "the clock of another thread is behind");
        assert!(first > next(0, -1, 1000));
        assert!(first > next(-1, 500_000, 1000), "the class goes before the time");
        assert!(first < next(1, -500_000, 1000));
        // An hour later than HAProxy's clock wraps.
        let late = next(0, 0, 5_000_000);
        assert!(first < late && next(0, -524_287, 5_000_000) < late);
        assert!([first, late, next(2047, 524_287, 1 << 60)].iter().all(|r| *r < Rank::LAST));
    }
}
