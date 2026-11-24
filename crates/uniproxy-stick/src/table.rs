//! Sharded, size-bounded, expiring table of per-key [`Entry`] data.
//!
//! Layout: `shards = next_pow2(4 * threads)`, each shard is a `Mutex` around a hash
//! index plus an intrusive LRU list stored in a `Vec` (no `unsafe`). The lock is held
//! only for lookup, insert, touch, eviction and purge. Counters in [`Entry`] are
//! atomics, so the hot path is `lock -> find/insert -> clone Arc -> unlock -> atomic add`.
//!
//! Bounds: `max_entries` is split evenly over shards. A full shard evicts its
//! least-recently-touched unpinned entry (exact LRU within a shard, approximate across
//! shards). An entry with live connections ([`ConnGuard`]) is never evicted or
//! expired. If a full shard has only pinned entries the insert is refused and the
//! caller fails closed.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::freq::FreqCounter;

/// Sentinel for "no slot" in the intrusive LRU list.
const NIL: usize = usize::MAX;

/// How many LRU candidates an eviction may skip while looking for an unpinned entry.
const EVICT_SCAN: usize = 32;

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

struct Slot<K> {
    key: K,
    entry: Arc<Entry>,
    /// Neighbour toward the most recently used end.
    newer: usize,
    /// Neighbour toward the least recently used end.
    older: usize,
}

/// One shard: hash index, slot arena and an LRU list (`mru` newest, `lru` oldest).
struct Shard<K> {
    index: HashMap<K, usize>,
    slots: Vec<Option<Slot<K>>>,
    free: Vec<usize>,
    mru: usize,
    lru: usize,
}

/// Per-call limits, copied out of the table so shards need no back-reference.
#[derive(Clone, Copy)]
struct Limits {
    cap: usize,
    expire_ms: u64,
    rate_period: Duration,
}

impl<K: Hash + Eq + Clone> Shard<K> {
    fn new() -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            mru: NIL,
            lru: NIL,
        }
    }

    fn slot(&self, i: usize) -> &Slot<K> {
        self.slots[i].as_ref().expect("live slot index")
    }

    fn slot_mut(&mut self, i: usize) -> &mut Slot<K> {
        self.slots[i].as_mut().expect("live slot index")
    }

    /// Detaches slot `i` from the LRU list.
    fn unlink(&mut self, i: usize) {
        let (newer, older) = {
            let s = self.slot(i);
            (s.newer, s.older)
        };
        if newer != NIL {
            self.slot_mut(newer).older = older;
        } else {
            self.mru = older;
        }
        if older != NIL {
            self.slot_mut(older).newer = newer;
        } else {
            self.lru = newer;
        }
    }

    /// Attaches slot `i` at the most recently used end.
    fn link_front(&mut self, i: usize) {
        let old_mru = self.mru;
        {
            let s = self.slot_mut(i);
            s.newer = NIL;
            s.older = old_mru;
        }
        if old_mru != NIL {
            self.slot_mut(old_mru).newer = i;
        } else {
            self.lru = i;
        }
        self.mru = i;
    }

    fn touch(&mut self, i: usize, now_ms: u64) {
        self.slot(i).entry.last_touch_ms.store(now_ms, Ordering::Relaxed);
        if self.mru != i {
            self.unlink(i);
            self.link_front(i);
        }
    }

    fn remove(&mut self, i: usize) {
        self.unlink(i);
        let slot = self.slots[i].take().expect("live slot index");
        self.index.remove(&slot.key);
        self.free.push(i);
    }

    /// Frees one unpinned entry, scanning at most `EVICT_SCAN` candidates from the LRU end.
    fn evict_one(&mut self) -> bool {
        let mut cur = self.lru;
        for _ in 0..EVICT_SCAN {
            if cur == NIL {
                break;
            }
            let (newer, pinned) = {
                let s = self.slot(cur);
                (s.newer, s.entry.pinned())
            };
            if !pinned {
                self.remove(cur);
                return true;
            }
            cur = newer;
        }
        false
    }

    /// Finds a live entry for `key`, lazily removing it if it has expired and is not pinned.
    fn find(&mut self, key: &K, now_ms: u64, expire_ms: u64) -> Option<usize> {
        let i = *self.index.get(key)?;
        let s = self.slot(i);
        let expired = now_ms.saturating_sub(s.entry.last_touch_ms()) > expire_ms;
        if expired && !s.entry.pinned() {
            self.remove(i);
            return None;
        }
        Some(i)
    }

    /// Returns the slot for `key`, inserting a fresh entry (and evicting if full).
    fn find_or_insert(&mut self, key: &K, now_ms: u64, lim: Limits) -> Option<usize> {
        if let Some(i) = self.find(key, now_ms, lim.expire_ms) {
            self.touch(i, now_ms);
            return Some(i);
        }
        if self.index.len() >= lim.cap && !self.evict_one() {
            return None;
        }
        let slot = Slot {
            key: key.clone(),
            entry: Arc::new(Entry::new(now_ms, lim.rate_period)),
            newer: NIL,
            older: NIL,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.slots[i] = Some(slot);
                i
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        };
        self.index.insert(key.clone(), i);
        self.link_front(i);
        Some(i)
    }

    /// Removes every unpinned entry idle for more than `expire_ms`. Walks from the LRU
    /// end and stops at the first fresh entry, because the list is in touch order.
    fn purge(&mut self, now_ms: u64, expire_ms: u64) -> usize {
        let mut removed = 0;
        let mut cur = self.lru;
        while cur != NIL {
            let (newer, idle, pinned) = {
                let s = self.slot(cur);
                let idle = now_ms.saturating_sub(s.entry.last_touch_ms()) > expire_ms;
                (s.newer, idle, s.entry.pinned())
            };
            if !idle {
                break;
            }
            if !pinned {
                self.remove(cur);
                removed += 1;
            }
            cur = newer;
        }
        removed
    }
}

/// Sharded, size-bounded map from key to [`Entry`], shared by all threads.
///
/// Generic over the key. The keys used by the proxy are [`StickKey`] (`IpAddr` or
/// `Box<[u8]>`).
pub struct Table<K> {
    shards: Box<[Mutex<Shard<K>>]>,
    shard_mask: usize,
    per_shard_cap: usize,
    hasher: RandomState,
    expire_ms: u64,
    rate_period: Duration,
}

impl<K: Hash + Eq + Clone + Send> Table<K> {
    /// Creates an empty table.
    ///
    /// # Panics
    /// Panics if `max_entries` is zero, or if `expire` or `rate_period` is shorter
    /// than 1 ms.
    pub fn new(cfg: TableConfig) -> Self {
        assert!(cfg.max_entries >= 1, "max_entries must be at least 1");
        let expire_ms = u64::try_from(cfg.expire.as_millis()).unwrap_or(u64::MAX);
        assert!(expire_ms >= 1, "expire must be at least 1 ms");
        // Rate period is validated by FreqCounter::new, but fail early here too.
        assert!(cfg.rate_period.as_millis() >= 1, "rate_period must be at least 1 ms");

        let mut shards = (4 * cfg.threads.max(1)).next_power_of_two();
        // Never more shards than entries, so every shard holds at least one entry.
        while shards > cfg.max_entries {
            shards /= 2;
        }
        let per_shard_cap = cfg.max_entries / shards;
        let shards: Box<[Mutex<Shard<K>>]> = (0..shards).map(|_| Mutex::new(Shard::new())).collect();
        Self {
            shard_mask: shards.len() - 1,
            shards,
            per_shard_cap,
            hasher: RandomState::new(),
            expire_ms,
            rate_period: cfg.rate_period,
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
        self.shards.iter().map(|m| lock(m).index.len()).sum()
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

    fn shard_for(&self, key: &K) -> &Mutex<Shard<K>> {
        let h = self.hasher.hash_one(key) as usize;
        &self.shards[h & self.shard_mask]
    }

    /// Returns the entry for `key`, creating it if needed, and marks it as touched at `now_ms`.
    ///
    /// Returns `None` only if the shard is full of pinned entries (see module docs).
    pub fn lookup_or_insert(&self, key: &K, now_ms: u64) -> Option<Arc<Entry>> {
        let mut shard = lock(self.shard_for(key));
        let i = shard.find_or_insert(key, now_ms, self.limits())?;
        Some(Arc::clone(&shard.slot(i).entry))
    }

    /// Starts tracking one connection on `key`. The returned guard keeps it counted
    /// until dropped, and also pins the entry. Also records one connection in
    /// `conn_rate`.
    ///
    /// Returns `None` if the entry cannot be created (fail closed).
    pub fn track_conn(&self, key: &K, now_ms: u64) -> Option<ConnGuard> {
        let entry = {
            let mut shard = lock(self.shard_for(key));
            let i = shard.find_or_insert(key, now_ms, self.limits())?;
            let entry = Arc::clone(&shard.slot(i).entry);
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
        self.shards
            .iter()
            .map(|m| lock(m).purge(now_ms, self.expire_ms))
            .sum()
    }
}

/// Takes a shard lock. A panic while holding the lock cannot corrupt the index in a way
/// that matters here (counters are atomics), so poisoning is ignored.
fn lock<K>(m: &Mutex<Shard<K>>) -> MutexGuard<'_, Shard<K>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
