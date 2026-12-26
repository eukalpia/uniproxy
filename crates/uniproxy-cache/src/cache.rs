//! The cache itself: lookup and invalidation. (`writer` has the way in.)
//!
//! State lives in one `Rc<RefCell<Inner>>`. The cache is therefore `!Send`: it belongs to
//! one thread, and every operation borrows it for a moment with no lock involved. Tickets
//! and writers hold a clone of the `Rc`, so they can outlive the caller's handle and stay
//! valid while the connection streams its body.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::config::{CacheConfig, ConfigError};
use crate::disk::Disk;
use crate::dump::{BLOCK, Dump, DumpEntry};
use crate::flight::Flights;
use crate::found::Found;
use crate::forgotten::Forgotten;
use crate::key::Primary;
use crate::old::{Body, Old};
use crate::policy::RequestInfo;
use crate::slice::Slice;
use crate::store::{Entry, Store};
use crate::view::{CachedResponse, RequestView};
use crate::writer::StoreTicket;

/// Counters since the cache was created, plus current occupancy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Lookups answered with a full response.
    pub hits: u64,
    /// Lookups answered with 304.
    pub not_modified: u64,
    /// Lookups that found no usable entry.
    pub misses: u64,
    /// Entries inserted.
    pub stores: u64,
    /// Entries removed to make room under `total_max_size`.
    pub evictions: u64,
    /// Writers that were abandoned, dropped unfinished, or failed their final check.
    pub abandoned: u64,
    /// Stored entries.
    pub entries: usize,
    /// Accounted bytes: stored entries plus in-flight writes. Never above `total_max_size`.
    pub bytes: usize,
    /// The part of `bytes` held by in-flight writers.
    pub reserved_bytes: usize,
}

/// What the cache has done for a request (`$upstream_cache_status` of nginx).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// It had the answer, or got it with one that was on its way already.
    Hit,
    Miss,
    /// It had an old one, in the place of which the server has sent another.
    Expired,
    /// The server had no answer, and the client got the old one.
    Stale,
    /// The client got the old one, which is being renewed.
    Updating,
    /// The server has said that the old one is still good.
    Revalidated,
    /// It was not asked.
    Bypass,
}

impl Status {
    pub const ALL: [Status; 7] = [Status::Hit, Status::Miss, Status::Expired, Status::Stale, Status::Updating, Status::Revalidated, Status::Bypass];

    pub fn as_str(self) -> &'static str {
        match self {
            Status::Hit => "HIT",
            Status::Miss => "MISS",
            Status::Expired => "EXPIRED",
            Status::Stale => "STALE",
            Status::Updating => "UPDATING",
            Status::Revalidated => "REVALIDATED",
            Status::Bypass => "BYPASS",
        }
    }
}

/// Outcome of [`Cache::lookup`].
#[derive(Debug)]
pub enum Lookup {
    /// A fresh entry matched. Serve it.
    Hit(CachedResponse),
    /// A fresh entry matched and the request's validators say the client's copy is
    /// current. Serve the 304.
    NotModified(CachedResponse),
    /// No usable entry, but this request may be stored. Forward it, then pass the origin
    /// response head to [`StoreTicket::accept_head`]. There may be an old one that is of some use
    /// ([`StoreTicket::has_old`]), also for a HEAD, whose own answer must not be stored.
    Miss(Box<StoreTicket>),
    /// It is on the disk, as far as is known here: whoever may wait for it has to look.
    OnDisk(Box<Found>),
    /// Neither lookup nor store is allowed for this request. Forward it and do nothing.
    Bypass,
}

/// A per-thread response cache. Cloning gives another handle to the same cache.
#[derive(Clone)]
pub struct Cache {
    pub(crate) inner: Rc<RefCell<Inner>>,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

/// A number that one thread counts and others may read: that costs the thread no more than any other number.
#[derive(Debug, Default)]
pub(crate) struct Tick(AtomicU64);

impl Tick {
    fn count(&self) {
        self.0.store(self.get() + 1, Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

/// What has become of the requests of one site on one thread.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    hits: Tick,
    not_modified: Tick,
    told: [Tick; Status::ALL.len()],
}

impl Tally {
    /// How many requests have ended as `status`.
    pub fn of(&self, status: Status) -> u64 {
        let in_memory = if status == Status::Hit { self.hits.get() + self.not_modified.get() } else { 0 };
        in_memory + self.told[status as usize].get()
    }
}

#[derive(Default, Debug)]
pub(crate) struct Counters {
    pub tally: Arc<Tally>,
    pub misses: u64,
    pub stores: u64,
    pub evictions: u64,
    pub abandoned: u64,
}

/// Identifies a response being written: the primary key plus the variant it is stored
/// under. Only one writer may hold a given key at a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PendingKey {
    pub primary: Box<[u8]>,
    pub vary: u8,
    pub variant: Box<[u8]>,
}

#[derive(Debug)]
pub(crate) struct Inner {
    pub cfg: CacheConfig,
    pub forgotten: Arc<Forgotten>,
    pub store: Store,
    /// Budget held by in-flight writers.
    pub reserved: usize,
    pub pending: HashSet<PendingKey>,
    pub counters: Counters,
    /// What does not fit in here, and what is to be there after a restart.
    pub disk: Option<Disk>,
    /// What is being fetched, by any thread. `None`: nobody waits for anybody.
    pub flights: Option<Arc<Flights>>,
}

impl Inner {
    fn used(&self) -> usize {
        self.store.bytes() + self.reserved
    }

    /// All the scopes and variants of a resource are in one bucket.
    pub fn bucket(&self, primary: &Primary) -> u64 {
        self.forgotten.hash(primary.resource())
    }

    /// Makes `n` bytes available by evicting least recently used entries. Never evicts
    /// when the request cannot succeed anyway, because in-flight bytes are not evictable.
    pub fn make_room(&mut self, n: usize) -> bool {
        let total = self.cfg.total_max_size;
        if self.reserved.saturating_add(n) > total {
            return false;
        }
        while self.used() + n > total {
            match self.store.evict_lru() {
                Some(_) => self.counters.evictions += 1,
                None => return false,
            }
        }
        true
    }
}

impl Cache {
    /// Creates an empty cache after validating `cfg`.
    pub fn new(cfg: CacheConfig) -> Result<Self, ConfigError> {
        Self::sharing(cfg, Arc::default())
    }

    /// The cache of one thread. It forgets what the others with the same `forgotten` are told to
    /// forget.
    pub fn sharing(cfg: CacheConfig, forgotten: Arc<Forgotten>) -> Result<Self, ConfigError> {
        Self::on_disk(cfg, forgotten, None)
    }

    /// The same in front of a cache on the disk, which the threads share.
    pub fn on_disk(cfg: CacheConfig, forgotten: Arc<Forgotten>, disk: Option<Disk>) -> Result<Self, ConfigError> {
        Self::with(cfg, forgotten, disk, Arc::default())
    }

    /// The same, which waits for what the other threads with the same `flights` fetch, if `cfg` says so.
    pub fn with(cfg: CacheConfig, forgotten: Arc<Forgotten>, disk: Option<Disk>, flights: Arc<Flights>) -> Result<Self, ConfigError> {
        cfg.validate()?;
        Ok(Self {
            inner: Rc::new(RefCell::new(Inner {
                cfg,
                forgotten,
                store: Store::new(),
                reserved: 0,
                pending: HashSet::new(),
                counters: Counters::default(),
                disk,
                flights: cfg.shares().then_some(flights),
            })),
        })
    }

    /// Looks up `req`. `now` is the current UNIX time in seconds.
    pub fn lookup(&self, req: &RequestView<'_>, now: u64) -> Lookup {
        let Some(info) = RequestInfo::parse(req) else { return Lookup::Bypass };
        let mut inner = self.inner.borrow_mut();
        match find_usable(&mut inner, &info, now) {
            Usable::Now(id) => hit(&mut inner, id, &info, now),
            usable => {
                drop(inner);
                self.look_further(info, None, usable.old(), now)
            }
        }
    }

    /// There is nothing fresh in memory. `slice`: which piece of the answer the request is for, if it is for one.
    pub(crate) fn look_further(&self, info: RequestInfo, slice: Option<Slice>, old: Option<Old>, now: u64) -> Lookup {
        let mut inner = self.inner.borrow_mut();
        inner.counters.misses += u64::from(info.may_lookup);
        // HEAD is answered from GET entries but never stored.
        let may_store = info.may_store && !info.head;
        // What is asked for with credentials never comes to the disk.
        let is_for_disk = !info.authorization && (info.may_lookup || may_store);
        let disk = inner.disk.as_ref().filter(|_| is_for_disk).map(|disk| disk.asked(&info.primary));
        let ticket = StoreTicket { inner: Rc::clone(&self.inner), asked: inner.forgotten.now(), info, disk, old, origin: None, slice };
        drop(inner);
        match ticket.on_disk(now) {
            Some(candidate) => Lookup::OnDisk(Box::new(Found::new(ticket, candidate))),
            None if ticket.is_of_use() => Lookup::Miss(Box::new(ticket)),
            None => Lookup::Bypass,
        }
    }

    /// Counts a request for which the cache has done this, unless it was a hit in memory.
    pub fn count(&self, status: Status) {
        self.inner.borrow().counters.tally.told[status as usize].count();
    }

    /// Forgets the request's URI in every scope, here and in the caches of the other threads, with
    /// what is still on its way from the server. Call this after a successful (2xx or 3xx)
    /// response to an unsafe method, before the client gets it, as RFC 9111 section 4.4 requires.
    /// Returns the number of entries that this cache had.
    pub fn invalidate(&self, req: &RequestView<'_>) -> usize {
        let primary = Primary::of(req);
        let mut inner = self.inner.borrow_mut();
        let bucket = inner.bucket(&primary);
        inner.forgotten.forget(bucket);
        if let Some(disk) = &inner.disk {
            disk.forget(&primary);
        }
        inner.store.remove_all(bucket, |e| e.primary.starts_with(primary.resource()))
    }

    /// Forgets everything, here and in the caches of the other threads, with what is on its way from
    /// the servers. (The memory of the others is free when they are told the same.) Returns the number
    /// of entries that this cache had. The disk is not cleared: that is done once for all threads.
    pub fn clear(&self) -> usize {
        let mut inner = self.inner.borrow_mut();
        inner.forgotten.forget_all();
        let had = inner.store.len();
        inner.store = Store::new();
        had
    }

    /// What is in it. `left`: how many entries may still be looked at.
    pub fn dump(&self, now: u64, left: &mut usize) -> Dump {
        let inner = self.inner.borrow();
        let most = inner.store.len().min(*left);
        *left -= most;
        let shown = |entry: &Entry| {
            let (age, life) = (entry.shown.age(now), &entry.shown.life);
            (age < life.kept && !inner.forgotten.has_changed(entry.bucket, entry.asked)).then(|| DumpEntry {
                hash: entry.bucket as u32,
                vary: if entry.vary == 0 { 0 } else { inner.forgotten.hash(&entry.variant) },
                size: entry.body.len(),
                blocks: entry.cost.div_ceil(BLOCK),
                refcount: Rc::strong_count(&entry.body) - 1,
                expire: life.fresh.saturating_sub(age),
            })
        };
        Dump {
            blocks_free: inner.cfg.total_max_size.saturating_sub(inner.used()) / BLOCK,
            entries: inner.store.recent().take(most).filter_map(shown).collect(),
            truncated: most < inner.store.len(),
        }
    }

    /// Current counters.
    pub fn stats(&self) -> Stats {
        let inner = self.inner.borrow();
        Stats {
            hits: inner.counters.tally.hits.get(),
            not_modified: inner.counters.tally.not_modified.get(),
            misses: inner.counters.misses,
            stores: inner.counters.stores,
            evictions: inner.counters.evictions,
            abandoned: inner.counters.abandoned,
            entries: inner.store.len(),
            bytes: inner.used(),
            reserved_bytes: inner.reserved,
        }
    }
}

impl StoreTicket {
    /// What the cache has to do with the request so far.
    pub fn status(&self) -> Status {
        match &self.old {
            _ if !self.info.may_lookup => Status::Bypass,
            Some(_) => Status::Expired,
            None => Status::Miss,
        }
    }

    /// Whether the answer of the server may be stored for this request, or there is an old one.
    pub(crate) fn is_of_use(&self) -> bool {
        self.info.may_store && (!self.info.head || self.old.is_some())
    }
}

/// What there is for a request in memory.
pub(crate) enum Usable {
    /// The entry with this number is fresh.
    Now(u32),
    /// It is not fresh any more.
    Once(Old),
    Nothing,
}

impl Usable {
    pub fn old(self) -> Option<Old> {
        match self {
            Usable::Once(old) => Some(old),
            Usable::Now(_) | Usable::Nothing => None,
        }
    }
}

/// Finds an entry for the request, a fresh one if there is any. Entries met on the way that are of no use
/// any more are removed.
pub(crate) fn find_usable(inner: &mut Inner, info: &RequestInfo, now: u64) -> Usable {
    if !info.may_lookup {
        return Usable::Nothing;
    }
    let bucket = inner.bucket(&info.primary);
    let (mut chosen, mut past) = (None, None);
    let mut gone = Vec::new();
    for id in inner.store.find(bucket, &info.primary.key) {
        let entry = inner.store.get(id);
        if !variant_matches(info, entry) {
            continue;
        }
        let (age, life) = (entry.shown.age(now), &entry.shown.life);
        if age >= life.kept || inner.forgotten.has_changed(bucket, entry.asked) {
            gone.push(id);
        } else if age < life.fresh {
            chosen = Some(id);
            break;
        } else {
            past = Some(id);
        }
    }
    for id in gone {
        inner.store.remove(id);
    }
    if let Some(id) = chosen {
        inner.store.touch(id);
        return Usable::Now(id);
    }
    let Some(id) = past else { return Usable::Nothing };
    inner.store.touch(id);
    let Entry { shown, vary, variant, body, .. } = inner.store.get(id);
    Usable::Once(Old { shown: shown.clone(), vary: *vary, variant: variant.clone(), body: Body::Memory(Rc::clone(body)) })
}

/// The answer from the fresh entry `id`.
fn hit(inner: &mut Inner, id: u32, info: &RequestInfo, now: u64) -> Lookup {
    let entry = inner.store.get(id);
    if entry.shown.is_current(info) {
        inner.counters.tally.not_modified.count();
        Lookup::NotModified(entry.shown.not_modified(now))
    } else {
        inner.counters.tally.hits.count();
        let body = (!info.head).then(|| Rc::clone(&entry.body));
        Lookup::Hit(CachedResponse { body, ..entry.shown.whole(Some(entry.body.len() as u64), now) })
    }
}

fn variant_matches(info: &RequestInfo, entry: &Entry) -> bool {
    entry.vary == 0 || info.variants.encode(entry.vary).as_slice() == entry.variant.as_ref()
}
