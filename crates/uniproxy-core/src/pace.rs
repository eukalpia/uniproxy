//! Bandwidth limits at work: a stream (a request with its response, or a TCP connection) waits
//! here for its turn. The arithmetic is in `uniproxy-pace`.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{BandwidthDef, BandwidthWay};
use uniproxy_pace::{Limit, Limits, Rate, Turns};
use uniproxy_rt as rt;
use uniproxy_rules::Bandwidth;

pub use uniproxy_pace::Way;

/// The limits of the configuration. What gives the key of each is compiled by the rules that name
/// it; here it is only checked, also for a limit that no rule names.
pub fn limits(defs: &[BandwidthDef], acls: &AclSet) -> Result<Arc<Limits>, String> {
    let mut limits = Vec::with_capacity(defs.len());
    for b in defs {
        let way = match b.way {
            BandwidthWay::Upload => Way::Up,
            BandwidthWay::Download => Way::Down,
        };
        let at = format!("{}:{}: bandwidth {}", b.file, b.line, b.name);
        let rate = Rate::new(b.bytes, b.period).ok_or_else(|| format!("{at}: the rate is zero"))?;
        limits.push(match &b.per {
            None => Limit::each(&b.name, way, rate, b.min_size as usize),
            Some(per) => {
                acls.expr(per).map_err(|e| format!("{at}: per: {}", e.message))?;
                Limit::together(&b.name, way, rate, b.min_size as usize, per)
            }
        });
    }
    Ok(Arc::new(limits.into_iter().collect()))
}

/// Bytes that are due this soon go at once: no timer is that exact, and the clock keeps count.
const SOON: Duration = Duration::from_millis(1);

/// The limits that one stream is under.
#[derive(Debug, Default)]
pub struct Pace(RefCell<Vec<Turns>>);

impl Pace {
    /// A stream under the limits that the rules have named.
    pub fn of(asked: &[Bandwidth]) -> Pace {
        let pace = Pace::default();
        pace.follow(asked);
        pace
    }

    /// Puts the stream under the limits that the rules have named. One that it is under already
    /// begins anew.
    pub fn follow(&self, asked: &[Bandwidth]) {
        if asked.is_empty() {
            return;
        }
        let (mut all, now) = (self.0.borrow_mut(), rt::now());
        for b in asked {
            let turns = b.limit.begin(b.rate, &b.key, now);
            match all.iter_mut().find(|t| Arc::ptr_eq(t.limit(), &b.limit)) {
                Some(old) => *old = turns,
                None => all.push(turns),
            }
        }
    }

    /// Whether anything limits the bytes that go this way.
    pub fn limits(&self, way: Way) -> bool {
        self.0.borrow().iter().any(|t| t.limit().way() == way)
    }

    /// Waits until some of `have` bytes may go, and says how many. `until` is told when that will
    /// be: nobody can be blamed for the silence before it.
    pub async fn some(&self, way: Way, have: usize, until: impl FnOnce(Instant)) -> usize {
        let most = self.0.borrow().iter().filter(|t| t.limit().way() == way).map(Turns::piece).min();
        let n = most.map_or(have, |most| most.min(have));
        self.turn(way, n, until).await;
        n
    }

    /// Waits for the turn of `n` bytes that go in one piece.
    pub async fn turn(&self, way: Way, n: usize, until: impl FnOnce(Instant)) {
        if n == 0 {
            return;
        }
        let now = rt::now();
        let begin = self.0.borrow().iter().filter(|t| t.limit().way() == way).map(|t| t.book(n, now)).max();
        let Some(begin) = begin.filter(|&at| at > now + SOON) else { return };
        let mut booked = Booked { pace: self, way, n };
        until(begin);
        rt::sleep_until(begin).await;
        booked.n = 0;
    }
}

/// Gives the bytes back when the stream ends while it waits: those that share the limit should not
/// wait for what is never sent.
struct Booked<'a> {
    pace: &'a Pace,
    way: Way,
    n: usize,
}

impl Drop for Booked<'_> {
    fn drop(&mut self) {
        if self.n > 0 {
            self.pace.0.borrow().iter().filter(|t| t.limit().way() == self.way).for_each(|t| t.give_back(self.n));
        }
    }
}
