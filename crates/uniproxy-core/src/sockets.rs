//! What comes in at each address of a frontend (HAProxy `option socket-stats`). The frontend has its own
//! counters; these are for a frontend with several addresses, and are there only where the configuration
//! asks for them.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

use uniproxy_addr::Addr;
use uniproxy_stats::FrontendStats;

/// An address and its counters. All threads write into them.
#[derive(Debug)]
pub struct Socket {
    /// The frontend that it is of, and what the `bind` line calls it.
    pub frontend: String,
    pub name: String,
    pub number: u32,
    pub address: Addr,
    /// `None`: it is the only address of its frontend, whose counters are its own.
    counts: Option<Counts>,
}

/// Away from what others read all the time.
#[derive(Debug, Default)]
#[repr(align(128))]
struct Counts {
    open: AtomicI64,
    most: AtomicI64,
    total: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    denied: AtomicU64,
    errors: AtomicU64,
}

/// The counters at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    pub open: i64,
    pub most: i64,
    pub total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub denied: u64,
    pub errors: u64,
}

impl Socket {
    /// `name`: of its `bind` line; without one it is called by its number, as in HAProxy.
    pub fn new(frontend: &str, name: Option<&str>, number: u32, address: Addr) -> Socket {
        Socket { counts: Some(Counts::default()), ..Socket::alone(frontend, name, number, address) }
    }

    /// The same for the only address of a frontend.
    pub fn alone(frontend: &str, name: Option<&str>, number: u32, address: Addr) -> Socket {
        let name = name.map_or_else(|| format!("sock-{number}"), str::to_owned);
        Socket { frontend: frontend.into(), name, number, address, counts: None }
    }

    fn count(&self, count: impl FnOnce(&Counts)) {
        if let Some(counts) = &self.counts {
            count(counts);
        }
    }

    pub(crate) fn opened(&self) {
        self.count(|c| {
            c.total.fetch_add(1, Relaxed);
            c.most.fetch_max(c.open.fetch_add(1, Relaxed) + 1, Relaxed);
        });
    }

    pub(crate) fn closed(&self) {
        self.count(|c| _ = c.open.fetch_sub(1, Relaxed));
    }

    /// Bytes of clients, and to them.
    pub fn moved(&self, came: u64, went: u64) {
        self.count(|c| {
            c.bytes_in.fetch_add(came, Relaxed);
            c.bytes_out.fetch_add(went, Relaxed);
        });
    }

    /// A rule has turned somebody away.
    pub fn denied(&self) {
        self.count(|c| _ = c.denied.fetch_add(1, Relaxed));
    }

    /// Somebody has sent what is no request.
    pub fn error(&self) {
        self.count(|c| _ = c.errors.fetch_add(1, Relaxed));
    }

    /// `frontend`: the counters of the one that it is of.
    pub fn seen(&self, frontend: &FrontendStats) -> Seen {
        let Some(c) = &self.counts else {
            return Seen {
                open: frontend.connections_current,
                most: frontend.connections_max as i64,
                total: frontend.connections_total,
                bytes_in: frontend.bytes_in,
                bytes_out: frontend.bytes_out,
                denied: frontend.denied,
                errors: frontend.errors,
            };
        };
        Seen {
            open: c.open.load(Relaxed),
            most: c.most.load(Relaxed),
            total: c.total.load(Relaxed),
            bytes_in: c.bytes_in.load(Relaxed),
            bytes_out: c.bytes_out.load(Relaxed),
            denied: c.denied.load(Relaxed),
            errors: c.errors.load(Relaxed),
        }
    }

    /// `clear counters`: the most at once begins again, and with `all` the sums as well.
    pub fn clear(&self, all: bool) {
        self.count(|c| {
            c.most.store(c.open.load(Relaxed), Relaxed);
            if all {
                [&c.total, &c.bytes_in, &c.bytes_out, &c.denied, &c.errors].into_iter().for_each(|sum| sum.store(0, Relaxed));
            }
        });
    }
}
