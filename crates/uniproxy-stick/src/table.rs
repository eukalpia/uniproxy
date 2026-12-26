//! Sharded, size-bounded, expiring table of per-key [`Entry`] data: the fixed-shape table
//! behind [`crate::RateLimiter`]. Schema-driven tables with HAProxy data types are in
//! [`crate::StickTable`].
//!
//! Layout: `shards = next_pow2(4 * threads)`, each shard is a `Mutex` around a hash
//! index plus an intrusive LRU list (`shard.rs`, no `unsafe`). The lock is held only for
//! lookup, insert, touch, eviction and purge. Counters in [`Entry`] are atomics, so the hot
//! path is `lock -> find/insert -> clone Arc -> unlock -> atomic add`.
//!
//! Bounds: `max_entries` is split evenly over shards. A full shard evicts its
//! least-recently-touched unpinned entry (exact LRU within a shard, approximate across
//! shards). An entry with live connections ([`ConnGuard`]) is never evicted or
//! expired. If a full shard has only pinned entries the insert is refused and the
//! caller fails closed.

use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::freq::FreqCounter;
use crate::shard::{Lru, Shard};

/// Default key type: a client address or raw bytes (for header-based keys).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StickKey {
    /// Client IP address.
    Ip(std::net::IpAddr),
    /// Raw key bytes, e.g. a header value.
    Bytes(Box<[u8]>),
}

/// Table sizing and timing.
#[derive(Debug, Clone)]
pub struct TableConfig {
    /// Number of worker threads. Shards scale with it (`next_pow2(4 * threads)`).
    pub threads: usize,
    /// Upper bound on the number of entries across all shards.
    pub max_entries: usize,
    /// Idle time after which an entry may be purged (lazily on lookup, or by [`Table::purge`]).
    pub expire: Duration,
    /// Period of the event-rate counters stored in each entry.
    pub rate_period: Duration,
}

/// Per-key data. Counters are atomics or [`FreqCounter`]s, so `&Entry` is shared freely.
#[derive(Debug)]
pub struct Entry {
    /// Time of the last lookup, written under the shard lock.
    last_touch_ms: AtomicU64,
    conn_cur: AtomicU32,
    conn_rate: FreqCounter,
    req_rate: FreqCounter,
    bytes_in_rate: FreqCounter,
    bytes_out_rate: FreqCounter,
    gpc0: AtomicU64,
}

impl Entry {
    fn new(now_ms: u64, rate_period: Duration) -> Self {
        Self {
            last_touch_ms: AtomicU64::new(now_ms),
            conn_cur: AtomicU32::new(0),
            conn_rate: FreqCounter::new(rate_period),
            req_rate: FreqCounter::new(rate_period),
            bytes_in_rate: FreqCounter::new(rate_period),
            bytes_out_rate: FreqCounter::new(rate_period),
            gpc0: AtomicU64::new(0),
        }
    }

    /// Live connections holding a [`ConnGuard`] on this entry.
    pub fn conn_cur(&self) -> u32 {
        self.conn_cur.load(Ordering::Acquire)
    }

    /// Connections started per period (incremented by [`Table::track_conn`]).
    pub fn conn_rate(&self) -> &FreqCounter {
        &self.conn_rate
    }

    /// Requests per period (counted by [`crate::RateLimiter::check`]).
    pub fn req_rate(&self) -> &FreqCounter {
        &self.req_rate
    }

    /// Bytes received per period (client to proxy). The caller adds the counts.
    pub fn bytes_in_rate(&self) -> &FreqCounter {
        &self.bytes_in_rate
    }

    /// Bytes sent per period (proxy to client). The caller adds the counts.
    pub fn bytes_out_rate(&self) -> &FreqCounter {
        &self.bytes_out_rate
    }

    /// General purpose counter 0.
    pub fn gpc0(&self) -> u64 {
        self.gpc0.load(Ordering::Relaxed)
    }

    /// Adds `n` to general purpose counter 0 and returns the new value.
    pub fn gpc0_add(&self, n: u64) -> u64 {
        self.gpc0.fetch_add(n, Ordering::Relaxed) + n
    }

    fn last_touch_ms(&self) -> u64 {
        self.last_touch_ms.load(Ordering::Relaxed)
    }

    fn pinned(&self) -> bool {
        self.conn_cur() > 0
    }
}

impl Lru for Entry {
    fn order(&self) -> u64 {
        self.last_touch_ms()
    }

    fn pinned(&self) -> bool {
        Entry::pinned(self)
    }
}

/// RAII connection tracker: holds one `conn_cur` slot on an entry until dropped.
#[derive(Debug)]
pub struct ConnGuard {
    entry: Arc<Entry>,
}

impl ConnGuard {
    /// The tracked entry.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.entry.conn_cur.fetch_sub(1, Ordering::Release);
    }
}

/// Per-call limits, copied out of the table so shards need no back-reference.
#[derive(Clone, Copy)]
struct Limits {
    cap: usize,
    expire_ms: u64,
    rate_period: Duration,
}

/// Lazy expiry: idle for more than `expire_ms`.
fn idle_expired(expire_ms: u64) -> impl Fn(&Entry, u64) -> bool {
    move |e, now| now.saturating_sub(e.last_touch_ms()) > expire_ms
}

fn never_refresh(_: &Entry, _: u64) -> bool {
    false
}

/// Returns the slot for `key` in `shard`, inserting a fresh entry (and evicting if full).
/// Touches the slot at `now_ms`.
fn find_or_insert<K: Hash + Eq + Clone>(
    shard: &mut Shard<K, Entry>,
    key: &K,
    now_ms: u64,
    lim: Limits,
) -> Option<usize> {
    let expired = idle_expired(lim.expire_ms);
    let mut drop_hook = |_: &Entry| {};
    if let Some(i) = shard.find(key, now_ms, &expired, &mut drop_hook) {
        touch(shard, i, now_ms);
        return Some(i);
    }
    let room = shard.ensure_room(
        lim.cap,
        now_ms,
        false,
        &expired,
        &never_refresh,
        &mut drop_hook,
    );
    if !room {
        return None;
    }
    Some(shard.insert(key.clone(), Entry::new(now_ms, lim.rate_period)))
}

fn touch<K: Hash + Eq + Clone>(shard: &mut Shard<K, Entry>, i: usize, now_ms: u64) {
    shard
        .value(i)
        .last_touch_ms
        .store(now_ms, Ordering::Relaxed);
    shard.reposition(i);
}

/// Sizing and timing check shared by [`Table::new`].
fn assert_config(cfg: &TableConfig) -> u64 {
    assert!(cfg.max_entries >= 1, "max_entries must be at least 1");
    let expire_ms = u64::try_from(cfg.expire.as_millis()).unwrap_or(u64::MAX);
    assert!(expire_ms >= 1, "expire must be at least 1 ms");
    // Rate period is validated by FreqCounter::new, but fail early here too.
    assert!(
        cfg.rate_period.as_millis() >= 1,
        "rate_period must be at least 1 ms"
    );
    expire_ms
}

/// Sharded, size-bounded map from key to [`Entry`], shared by all threads.
///
/// Generic over the key. The keys used by the proxy are [`StickKey`] (`IpAddr` or
/// `Box<[u8]>`).
pub struct Table<K> {
    shards: Box<[Mutex<Shard<K, Entry>>]>,
    shard_mask: usize,
    per_shard_cap: usize,
    hasher: RandomState,
    expire_ms: u64,
    rate_period: Duration,
    purge_cursor: AtomicUsize,
}

/// Minimum entries per shard for [`Table::new`].
const MIN_TABLE_PER_SHARD: usize = 16;

impl<K: Hash + Eq + Clone + Send> Table<K> {
    /// Creates an empty table.
    ///
    /// # Panics
    /// Panics if `max_entries` is zero, or if `expire` or `rate_period` is shorter
    /// than 1 ms.
    pub fn new(cfg: TableConfig) -> Self {
        let expire_ms = assert_config(&cfg);

        let mut shards = (4 * cfg.threads.max(1)).next_power_of_two();
        // Never more shards than entries, and keep small tables in fewer shards so uneven
        // hashing does not evict keys far below `max_entries`.
        while shards > 1 && cfg.max_entries / shards < MIN_TABLE_PER_SHARD {
            shards /= 2;
        }
        let per_shard_cap = cfg.max_entries / shards;
        let shards: Box<[Mutex<Shard<K, Entry>>]> =
            (0..shards).map(|_| Mutex::new(Shard::new())).collect();
        Self {
            shard_mask: shards.len() - 1,
            shards,
            per_shard_cap,
            hasher: RandomState::new(),
            expire_ms,
            rate_period: cfg.rate_period,
            purge_cursor: AtomicUsize::new(0),
        }
    }

    /// Period of the rate counters in each entry.
    pub fn rate_period(&self) -> Duration {
        self.rate_period
    }

    /// Number of shards.
    pub fn shards(&self) -> usize {
        self.shards.len()
    }

    /// Upper bound on entries. Never exceeded.
    pub fn capacity(&self) -> usize {
        self.per_shard_cap * self.shards.len()
    }

    /// Current number of entries (takes every shard lock in turn).
    pub fn len(&self) -> usize {
        self.shards.iter().map(|m| lock(m).len()).sum()
    }

    /// Whether the table holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn limits(&self) -> Limits {
        Limits {
            cap: self.per_shard_cap,
            expire_ms: self.expire_ms,
            rate_period: self.rate_period,
        }
    }

    fn shard_for(&self, key: &K) -> &Mutex<Shard<K, Entry>> {
        let h = self.hasher.hash_one(key) as usize;
        &self.shards[h & self.shard_mask]
    }

    /// Returns the entry for `key`, creating it if needed, and marks it as touched at `now_ms`.
    ///
    /// Returns `None` only if the shard is full of pinned entries (see module docs).
    pub fn lookup_or_insert(&self, key: &K, now_ms: u64) -> Option<Arc<Entry>> {
        let mut shard = lock(self.shard_for(key));
        let i = find_or_insert(&mut shard, key, now_ms, self.limits())?;
        Some(Arc::clone(shard.value(i)))
    }

    /// Starts tracking one connection on `key`. The returned guard keeps it counted
    /// until dropped, and also pins the entry. Also records one connection in
    /// `conn_rate`.
    ///
    /// Returns `None` if the entry cannot be created (fail closed).
    pub fn track_conn(&self, key: &K, now_ms: u64) -> Option<ConnGuard> {
        let entry = {
            let mut shard = lock(self.shard_for(key));
            let i = find_or_insert(&mut shard, key, now_ms, self.limits())?;
            let entry = Arc::clone(shard.value(i));
            // Incremented under the shard lock, so eviction and purge see a consistent pin.
            entry.conn_cur.fetch_add(1, Ordering::Relaxed);
            entry
        };
        entry.conn_rate.add(now_ms, 1);
        Some(ConnGuard { entry })
    }

    /// Removes idle, unpinned entries. Returns how many were removed. Shards are locked
    /// one at a time, so this never blocks the whole table.
    pub fn purge(&self, now_ms: u64) -> usize {
        let expired = idle_expired(self.expire_ms);
        let mut drop_hook = |_: &Entry| {};
        self.shards
            .iter()
            .map(|m| lock(m).purge(usize::MAX, now_ms, &expired, &never_refresh, &mut drop_hook).0)
            .sum()
    }

    /// Incremental purge: inspects at most `budget` idle entries across shards, starting where
    /// the last call stopped.
    pub fn purge_some(&self, now_ms: u64, budget: usize) -> usize {
        let expired = idle_expired(self.expire_ms);
        let mut drop_hook = |_: &Entry| {};
        let n = self.shards.len();
        let start = self.purge_cursor.load(Ordering::Relaxed) % n;
        let mut removed = 0;
        let mut inspected = 0;
        let mut at = start;
        for step in 0..n {
            if inspected >= budget {
                break;
            }
            at = (start + step) % n;
            let (got, seen) = lock(&self.shards[at]).purge(
                budget - inspected,
                now_ms,
                &expired,
                &never_refresh,
                &mut drop_hook,
            );
            removed += got;
            inspected += seen;
        }
        let next = if inspected >= budget && removed > 0 { at } else { (at + 1) % n };
        self.purge_cursor.store(next, Ordering::Relaxed);
        removed
    }
}

/// Takes a shard lock. A panic while holding the lock cannot corrupt the index in a way
/// that matters here (counters are atomics), so poisoning is ignored.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
