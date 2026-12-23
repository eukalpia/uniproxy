//! `clear counters`: the cumulative counters start again from zero.
//!
//! Each thread writes only its own block, so the threads are not asked to do anything. Clearing
//! stores the sum of every cumulative slot as it is now, and readers subtract that from the sum
//! they read. Gauges (open connections) and rates are not cleared.

use std::sync::atomic::Ordering::Release;

use crate::{block, hist};
use crate::layout::{Layout, be, fe};
use crate::registry::{Registry, ServerId};
use crate::snapshot::HTTP_CLASSES;

/// The slots of a frontend that only grow, relative to its base.
fn frontend_cumulative() -> impl Iterator<Item = usize> {
    [fe::CONNECTIONS_TOTAL, fe::REQUESTS_TOTAL, fe::BYTES_IN, fe::BYTES_OUT, fe::DENIED, fe::ERRORS]
        .into_iter()
        .chain(fe::RESPONSES..fe::RESPONSES + HTTP_CLASSES)
}

/// The slots of a backend or server that only grow, relative to its base: the counters and the
/// histograms (`hist::SLOTS` each, the sum included).
fn object_cumulative() -> impl Iterator<Item = usize> {
    [
        be::SESSIONS_TOTAL,
        be::REQUESTS_TOTAL,
        be::BYTES_IN,
        be::BYTES_OUT,
        be::CONNECT_ERRORS,
        be::RESPONSE_ERRORS,
        be::RETRIES,
    ]
    .into_iter()
    .chain(be::RESPONSES..be::RESPONSES + HTTP_CLASSES)
    .chain(be::CONNECT_HIST..be::CONNECT_HIST + 3 * hist::SLOTS)
}

impl Registry {
    /// `clear counters`: the maxima start from what is open now. Nothing is written by the
    /// threads: the maxima are read as the threads' current values until a thread keeps a new one.
    pub fn clear_maxima(&self) {
        self.clears.fetch_add(1, Release);
    }

    /// Makes the cumulative counters of all frontends, backends and servers start from zero, and
    /// the maxima start from what is open now.
    pub fn clear_all(&self) {
        self.clear_maxima();
        let layout: Layout = self.layout();
        for i in 0..self.frontend_names.len() {
            for off in frontend_cumulative() {
                self.clear_slot(layout.frontend_base(i) + off);
            }
        }
        for i in 0..self.backends() {
            for off in object_cumulative() {
                self.clear_slot(layout.backend_base(i) + off);
            }
        }
        for i in 0..self.server_names.len() {
            self.clear_server_slots(i);
        }
    }

    /// Makes the cumulative counters of one server start from zero. Its backend keeps its own.
    pub fn clear_server(&self, id: ServerId) {
        self.clear_server_slots(id.index());
    }

    fn clear_server_slots(&self, index: usize) {
        let base = self.layout().server_base(index);
        for off in object_cumulative() {
            self.clear_slot(base + off);
        }
    }

    fn clear_slot(&self, slot: usize) {
        // Pairs with `Reader::sum`.
        self.baseline()[slot].store(block::sum(self.blocks(), slot), Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::RegistryBuilder;

    #[test]
    fn clearing_starts_the_sums_again_and_leaves_what_is_open() {
        let mut b = RegistryBuilder::new();
        let site = b.frontend("site");
        let pool = b.backend("pool");
        let (one, two) = (b.server(pool, "s1", false), b.server(pool, "s2", false));
        let reg = b.build(1).unwrap();
        let t = reg.thread(0).unwrap();
        let some_traffic = || {
            t.frontend(site).connection_opened(0);
            for id in [one, two] {
                t.server(id).session_opened(0);
                t.server(id).connect_time(std::time::Duration::from_millis(3));
            }
        };
        some_traffic();
        reg.clear_server(one);
        let now = reg.snapshot(0);
        let seen = |s: usize| (now.servers[s].traffic.sessions_total, now.servers[s].traffic.connect_time.count());
        assert_eq!((seen(0), seen(1)), ((0, 0), (1, 1)));
        reg.clear_all();
        some_traffic();
        let now = reg.snapshot(0);
        assert_eq!((now.frontends[0].connections_total, now.frontends[0].connections_current), (1, 2));
        assert_eq!((now.servers[1].traffic.sessions_total, now.servers[1].traffic.sessions_current), (1, 2));
    }

    #[test]
    fn a_sum_read_while_it_is_cleared_is_not_below_zero() {
        let mut b = RegistryBuilder::new();
        let site = b.frontend("site");
        let reg = b.build(1).unwrap();
        let over = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let t = reg.thread(0).unwrap();
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    t.frontend(site).request(0);
                }
            });
            s.spawn(|| {
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    reg.clear_all();
                }
            });
            let worst = (0..20_000).map(|_| reg.snapshot(0).frontends[0].requests_total).max();
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(worst < Some(u64::MAX / 2), "{worst:?}");
        });
    }

    #[test]
    fn cumulative_slots_stay_inside_their_objects() {
        assert!(frontend_cumulative().all(|s| s < fe::SLOTS));
        assert!(object_cumulative().all(|s| s < be::SLOTS));
        assert!(object_cumulative().count() == 7 + HTTP_CLASSES + 3 * hist::SLOTS);
    }
}
