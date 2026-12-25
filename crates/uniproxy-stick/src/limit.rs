//! `N / period` per-key rate limiter on top of a [`Table`].

use std::hash::Hash;
use std::time::Duration;

use uniproxy_config::model::{Period, RateLimit};

use crate::table::{StickKey, Table, TableConfig};

/// Entries kept per table by [`RateLimiter::from_config`]. Each entry is a few hundred
/// bytes, so this bounds the limiter's memory to tens of MB at most.
pub const DEFAULT_MAX_ENTRIES: usize = 1 << 18;

/// Outcome of [`RateLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The request is within the limit.
    Allow,
    /// Over the limit. Send this request again no sooner than `retry_after`.
    Deny {
        /// Time until one more request would be admitted, if nothing else is counted.
        retry_after: Duration,
    },
}

/// Limits each key to `limit` events per `period` over a sliding window.
///
/// Every call counts as an event, including denied ones. This is the same as
/// HAProxy's `http_req_rate` (a client that ignores `Retry-After` stays blocked).
pub struct RateLimiter<K> {
    table: Table<K>,
    limit: u32,
    period: Duration,
}

impl<K: Hash + Eq + Clone + Send> RateLimiter<K> {
    /// Creates a limiter that admits `limit` events per `table.rate_period()`.
    /// `limit == 0` denies everything.
    pub fn new(table: Table<K>, limit: u32) -> Self {
        let period = table.rate_period();
        Self {
            table,
            limit,
            period,
        }
    }

    /// Maximum events per period.
    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Length of the window.
    pub fn period(&self) -> Duration {
        self.period
    }

    /// The underlying table, for purge scheduling and inspection.
    pub fn table(&self) -> &Table<K> {
        &self.table
    }

    /// Counts one event for `key` at `now_ms` and decides whether to admit it.
    ///
    /// The decision reads the window before counting, so the event is admitted when
    /// `before + P <= limit * P`, where `P` is the period in ms. With `threads` concurrent
    /// callers on one key, up to `threads - 1` extra events can pass the check together
    /// (see `tests/limiter.rs`). The first `limit` events are always admitted.
    ///
    /// If the table is full of pinned entries the key cannot be tracked. The request is
    /// denied with `retry_after = period` (fail closed).
    pub fn check(&self, key: &K, now_ms: u64) -> Decision {
        let Some(entry) = self.table.lookup_or_insert(key, now_ms) else {
            return Decision::Deny {
                retry_after: self.period,
            };
        };
        let counter = entry.req_rate();
        let p = counter.period_ms();
        if self.limit == 0 {
            counter.add(now_ms, 1);
            return Decision::Deny {
                retry_after: self.period,
            };
        }
        let before = counter.total(now_ms);
        // The product can be larger than 64 bits; saturating keeps the comparison right.
        let admit = before.saturating_add(p) <= u64::from(self.limit).saturating_mul(p);
        counter.add(now_ms, 1);
        if admit {
            return Decision::Allow;
        }
        // Retry-After: one more event fits once the window total, now including this
        // denied event, has fallen to (limit - 1) * P. The solver returns the smallest
        // such delay in ms. At least 1 ms, so clients never retry with 0.
        let target = (u64::from(self.limit) - 1).saturating_mul(p);
        let ms = counter.ms_until_total_at_most(now_ms, target).max(1);
        Decision::Deny {
            retry_after: Duration::from_millis(ms),
        }
    }
}

impl RateLimiter<StickKey> {
    /// Builds a limiter from the parsed `rate_limit` config.
    ///
    /// Entries expire after `2 * period` idle. An entry idle that long has a window
    /// total of 0, the same as a fresh one, so expiry does not change any decision.
    ///
    /// Keys: with [`uniproxy_config::model::RateKey::Ip`] pass `StickKey::Ip`. With
    /// `RateKey::Header` pass `StickKey::Bytes` (the header value). The limiter does not
    /// check which kind is passed.
    pub fn from_config(cfg: &RateLimit, threads: usize) -> Self {
        let period = match cfg.period {
            Period::Second => Duration::from_secs(1),
            Period::Minute => Duration::from_secs(60),
            Period::Hour => Duration::from_secs(3600),
        };
        let table = Table::new(TableConfig {
            threads,
            max_entries: DEFAULT_MAX_ENTRIES,
            expire: period * 2,
            rate_period: period,
        });
        Self::new(table, cfg.count)
    }
}
