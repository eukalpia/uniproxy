//! What a UDP listener counts beside the statistics of all listeners: its datagrams, and those that were
//! lost here with the reason. Each thread has numbers of its own, which nobody else writes.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Why a datagram went no further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// A `connection` rule.
    Rules,
    /// `max_sessions`, and nobody made room.
    Sessions,
    /// `max_sessions_per_client`
    Client,
    /// No server takes a client now.
    Server,
    /// The listener is disabled, or the process ends: there are no new sessions.
    Closed,
    /// Longer than the way to the other side takes.
    Size,
    /// The system has no room for more at the moment.
    Buffer,
    /// The system has refused it for another reason.
    Refused,
}

impl Lost {
    pub const ALL: [(Lost, &'static str); 8] = [
        (Lost::Rules, "rules"),
        (Lost::Sessions, "sessions"),
        (Lost::Client, "client"),
        (Lost::Server, "server"),
        (Lost::Closed, "closed"),
        (Lost::Size, "size"),
        (Lost::Buffer, "buffer"),
        (Lost::Refused, "refused"),
    ];
}

/// The numbers of one thread, away from those of the others.
#[derive(Default)]
#[repr(align(128))]
struct OfThread {
    up: AtomicU64,
    down: AtomicU64,
    lost: [AtomicU64; Lost::ALL.len()],
    evicted: AtomicU64,
}

/// Only the thread of the number adds to it.
fn add(to: &AtomicU64, n: usize) {
    to.store(to.load(Relaxed) + n as u64, Relaxed);
}

pub struct Counts(Vec<OfThread>);

/// The part of one thread.
#[derive(Clone, Copy)]
pub(super) struct Mine<'a>(&'a OfThread);

impl Counts {
    pub(super) fn new(threads: usize) -> Counts {
        Counts((0..threads.max(1)).map(|_| OfThread::default()).collect())
    }

    pub(super) fn of(&self, thread: usize) -> Mine<'_> {
        Mine(&self.0[thread])
    }

    fn sum(&self, what: impl Fn(&OfThread) -> &AtomicU64) -> u64 {
        self.0.iter().map(|t| what(t).load(Relaxed)).sum()
    }

    /// Datagrams that were passed on to servers, and to clients.
    pub fn passed(&self) -> (u64, u64) {
        (self.sum(|t| &t.up), self.sum(|t| &t.down))
    }

    pub fn lost(&self, why: Lost) -> u64 {
        self.sum(|t| &t.lost[why as usize])
    }

    /// Sessions that ended early, to make room for new ones.
    pub fn evicted(&self) -> u64 {
        self.sum(|t| &t.evicted)
    }
}

impl Mine<'_> {
    pub fn up(self, n: usize) {
        add(&self.0.up, n);
    }

    pub fn down(self, n: usize) {
        add(&self.0.down, n);
    }

    pub fn lost(self, why: Lost, n: usize) {
        add(&self.0.lost[why as usize], n);
    }

    pub fn evicted(self) {
        add(&self.0.evicted, 1);
    }
}

/// The numbers of these listeners, by name, for `/metrics`. (A name has no characters that need care.)
pub fn prometheus<'a>(all: impl Iterator<Item = (&'a str, &'a Counts)> + Clone, out: &mut String) {
    let mut say = |name: &str, help: &str, of: &dyn Fn(&str, &Counts, &mut String)| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
        all.clone().for_each(|(listener, counts)| of(listener, counts, out));
    };
    say("uniproxy_udp_datagrams_total", "Datagrams passed on, from clients (in) and to them (out).", &|l, c, out| {
        let (up, down) = c.passed();
        for (way, n) in [("in", up), ("out", down)] {
            let _ = writeln!(out, "uniproxy_udp_datagrams_total{{frontend=\"{l}\",direction=\"{way}\"}} {n}");
        }
    });
    say("uniproxy_udp_lost_total", "Datagrams that were not passed on, by reason.", &|l, c, out| {
        for (why, name) in Lost::ALL {
            let _ = writeln!(out, "uniproxy_udp_lost_total{{frontend=\"{l}\",reason=\"{name}\"}} {}", c.lost(why));
        }
    });
    say("uniproxy_udp_evicted_total", "Sessions without an answer that ended to make room.", &|l, c, out| {
        let _ = writeln!(out, "uniproxy_udp_evicted_total{{frontend=\"{l}\"}} {}", c.evicted());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_threads_are_summed_and_every_reason_has_its_own_number() {
        let c = Counts::new(2);
        for (i, (why, _)) in Lost::ALL.iter().enumerate() {
            assert_eq!(*why as usize, i);
            c.of(i % 2).lost(*why, i + 1);
        }
        c.of(0).up(3);
        c.of(1).up(4);
        c.of(1).down(5);
        assert_eq!((c.passed(), c.lost(Lost::Rules), c.lost(Lost::Refused)), ((7, 5), 1, 8));
        let mut text = String::new();
        prometheus([("udp:dns", &c)].into_iter(), &mut text);
        for line in ["uniproxy_udp_datagrams_total{frontend=\"udp:dns\",direction=\"in\"} 7", "uniproxy_udp_lost_total{frontend=\"udp:dns\",reason=\"size\"} 6"] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert_eq!(text.matches("# TYPE").count(), 3);
    }
}
