//! The cache itself: lookup, store tickets, and streaming writers.
//!
//! State lives in one `Rc<RefCell<Inner>>`. The cache is therefore `!Send`: it belongs to
//! one thread, and every operation borrows it for a moment with no lock involved. Tickets
//! and writers hold a clone of the `Rc`, so they can outlive the caller's handle and stay
//! valid while the connection streams its body.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::rc::Rc;

use crate::config::{CacheConfig, ConfigError};
use crate::dump::{BLOCK, Dump, DumpEntry};
use crate::headers::{etag_weak_eq, split_list};
use crate::key::primary_key;
use crate::policy::{self, Decision, RequestInfo};
use crate::store::{Entry, Store, head_cost};
use crate::view::{CachedResponse, Header, RequestView, ResponseView};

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

/// Outcome of [`Cache::lookup`].
#[derive(Debug)]
pub enum Lookup {
    /// A fresh entry matched. Serve it.
    Hit(CachedResponse),
    /// A fresh entry matched and the request's validators say the client's copy is
    /// current. Serve the 304.
    NotModified(CachedResponse),
    /// No usable entry, but this request may be stored. Forward it, then pass the origin
    /// response head to [`StoreTicket::accept_head`].
    Miss(StoreTicket),
    /// Neither lookup nor store is allowed for this request. Forward it and do nothing.
    Bypass,
}

/// A per-thread response cache. Cloning gives another handle to the same cache.
#[derive(Clone)]
pub struct Cache {
    inner: Rc<RefCell<Inner>>,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

#[derive(Default, Debug)]
struct Counters {
    hits: u64,
    not_modified: u64,
    misses: u64,
    stores: u64,
    evictions: u64,
    abandoned: u64,
}

/// Identifies a response being written: the primary key plus the variant it is stored
/// under. Only one writer may hold a given key at a time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PendingKey {
    primary: Box<[u8]>,
    vary: u8,
    variant: Box<[u8]>,
}

#[derive(Debug)]
struct Inner {
    cfg: CacheConfig,
    /// Per-process random keys (SipHash), so clients cannot pick colliding keys.
    hasher: RandomState,
    store: Store,
    /// Budget held by in-flight writers.
    reserved: usize,
    pending: HashSet<PendingKey>,
    counters: Counters,
}

impl Inner {
    fn used(&self) -> usize {
        self.store.bytes() + self.reserved
    }

    fn bucket(&self, primary: &[u8]) -> u64 {
        self.hasher.hash_one(primary)
    }

    /// Makes `n` bytes available by evicting least recently used entries. Never evicts
    /// when the request cannot succeed anyway, because in-flight bytes are not evictable.
    fn make_room(&mut self, n: usize) -> bool {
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

    fn remove_matching(
        &mut self,
        bucket: u64,
        primary: &[u8],
        pred: impl Fn(&Entry) -> bool,
    ) -> usize {
        let ids = self.store.find(bucket, primary);
        let mut removed = 0;
        for id in ids {
            if pred(self.store.get(id)) {
                self.store.remove(id);
                removed += 1;
            }
        }
        removed
    }
}

impl Cache {
    /// Creates an empty cache after validating `cfg`.
    pub fn new(cfg: CacheConfig) -> Result<Self, ConfigError> {
        cfg.validate()?;
        Ok(Self {
            inner: Rc::new(RefCell::new(Inner {
                cfg,
                hasher: RandomState::new(),
                store: Store::new(),
                reserved: 0,
                pending: HashSet::new(),
                counters: Counters::default(),
            })),
        })
    }

    /// Looks up `req`. `now` is the current UNIX time in seconds.
    pub fn lookup(&self, req: &RequestView<'_>, now: u64) -> Lookup {
        let Some(info) = RequestInfo::parse(req) else {
            return Lookup::Bypass;
        };
        let mut inner = self.inner.borrow_mut();
        let bucket = inner.bucket(&info.primary);

        if info.may_lookup {
            if let Some(response) = find_usable(&mut inner, bucket, &info, now) {
                return response;
            }
            inner.counters.misses += 1;
        }

        // HEAD is answered from GET entries but never stored.
        if info.head || !info.may_store {
            return Lookup::Bypass;
        }
        drop(inner);
        Lookup::Miss(StoreTicket {
            inner: Rc::clone(&self.inner),
            info,
        })
    }

    /// Removes every entry for the request's URI. Call this after a successful (2xx or
    /// 3xx) response to an unsafe method, as RFC 9111 section 4.4 requires. Returns the
    /// number of entries removed.
    pub fn invalidate(&self, req: &RequestView<'_>) -> usize {
        let primary = primary_key(req.scheme, req.host, req.target);
        let mut inner = self.inner.borrow_mut();
        let bucket = inner.bucket(&primary);
        inner.remove_matching(bucket, &primary, |_| true)
    }

    /// What is in it. `left`: how many entries may still be looked at.
    pub fn dump(&self, now: u64, left: &mut usize) -> Dump {
        let inner = self.inner.borrow();
        let most = inner.store.len().min(*left);
        *left -= most;
        let shown = |entry: &Entry| {
            let age = policy::current_age(entry.initial_age, entry.response_time, now);
            (age < entry.lifetime).then(|| DumpEntry {
                hash: entry.bucket as u32,
                vary: if entry.vary == 0 { 0 } else { inner.hasher.hash_one(&entry.variant) },
                size: entry.body.len(),
                blocks: entry.cost.div_ceil(BLOCK),
                refcount: Rc::strong_count(&entry.body) - 1,
                expire: entry.lifetime - age,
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
            hits: inner.counters.hits,
            not_modified: inner.counters.not_modified,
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

/// Finds a fresh entry for the request. Stale entries met on the way are removed.
fn find_usable(inner: &mut Inner, bucket: u64, info: &RequestInfo, now: u64) -> Option<Lookup> {
    let mut chosen = None;
    let mut stale = Vec::new();
    for id in inner.store.find(bucket, &info.primary) {
        let entry = inner.store.get(id);
        if !variant_matches(info, entry) {
            continue;
        }
        if policy::current_age(entry.initial_age, entry.response_time, now) < entry.lifetime {
            chosen = Some(id);
            break;
        }
        stale.push(id);
    }
    for id in stale {
        inner.store.remove(id);
    }
    let id = chosen?;
    inner.store.touch(id);
    let entry = inner.store.get(id);
    if conditional_matches(info, entry) {
        inner.counters.not_modified += 1;
        Some(Lookup::NotModified(not_modified_response(entry, now)))
    } else {
        inner.counters.hits += 1;
        Some(Lookup::Hit(full_response(entry, info.head, now)))
    }
}

fn variant_matches(info: &RequestInfo, entry: &Entry) -> bool {
    entry.vary == 0 || info.variants.encode(entry.vary).as_slice() == entry.variant.as_ref()
}

/// RFC 9110 section 13.1: If-None-Match wins over If-Modified-Since when present.
fn conditional_matches(info: &RequestInfo, entry: &Entry) -> bool {
    if !info.if_none_match.is_empty() {
        return info.if_none_match.iter().any(|line| {
            split_list(line).into_iter().any(|item| {
                item == b"*"
                    || entry
                        .etag
                        .as_deref()
                        .is_some_and(|tag| etag_weak_eq(item, tag))
            })
        });
    }
    match (info.if_modified_since, entry.last_modified) {
        (Some(since), Some(modified)) => modified <= since,
        _ => false,
    }
}

fn full_response(entry: &Entry, head: bool, now: u64) -> CachedResponse {
    let age = policy::served_age(entry.initial_age, entry.response_time, now);
    let mut headers = entry.headers.clone();
    headers.push(Header {
        name: b"content-length".to_vec(),
        value: entry.body.len().to_string().into_bytes(),
    });
    headers.push(Header {
        name: b"age".to_vec(),
        value: age.to_string().into_bytes(),
    });
    CachedResponse {
        status: 200,
        headers,
        body: (!head).then(|| Rc::clone(&entry.body)),
        age,
    }
}

/// Fields a 304 must carry (RFC 9111 section 4.3.4), plus Age.
const NOT_MODIFIED_FIELDS: [&[u8]; 7] = [
    b"cache-control",
    b"content-location",
    b"date",
    b"etag",
    b"expires",
    b"last-modified",
    b"vary",
];

fn not_modified_response(entry: &Entry, now: u64) -> CachedResponse {
    let age = policy::served_age(entry.initial_age, entry.response_time, now);
    let mut headers: Vec<Header> = entry
        .headers
        .iter()
        .filter(|h| NOT_MODIFIED_FIELDS.contains(&h.name.as_slice()))
        .cloned()
        .collect();
    headers.push(Header {
        name: b"age".to_vec(),
        value: age.to_string().into_bytes(),
    });
    CachedResponse {
        status: 304,
        headers,
        body: None,
        age,
    }
}

/// Permission to store the response to one missed request.
pub struct StoreTicket {
    inner: Rc<RefCell<Inner>>,
    info: RequestInfo,
}

impl fmt::Debug for StoreTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreTicket").finish_non_exhaustive()
    }
}

impl StoreTicket {
    /// Decides from the origin response head whether to store it. Returns a writer to
    /// receive the body, or `None` when the response must not be cached or another writer
    /// already holds this key (the response then passes through uncached).
    pub fn accept_head(self, resp: &ResponseView<'_>, now: u64) -> Option<Writer> {
        let StoreTicket { inner, info } = self;
        let cfg = inner.borrow().cfg;
        let decision = policy::evaluate(&cfg, resp, now, info.authorization)?;
        let Decision {
            headers,
            etag,
            last_modified,
            vary,
            initial_age,
            lifetime,
            content_length,
            header_bytes,
        } = decision;

        let key = PendingKey {
            primary: info.primary.clone().into_boxed_slice(),
            vary,
            variant: info.variants.encode(vary).into_boxed_slice(),
        };
        let cost = head_cost(key.primary.len(), key.variant.len(), &headers);

        let mut guard = inner.borrow_mut();
        if guard.pending.contains(&key) {
            return None;
        }
        if vary != 0 {
            let bucket = guard.bucket(&key.primary);
            let stored_others = guard
                .store
                .find(bucket, &key.primary)
                .into_iter()
                .filter(|id| {
                    let e = guard.store.get(*id);
                    !(e.vary == key.vary && e.variant == key.variant)
                })
                .count();
            let pending_others = guard
                .pending
                .iter()
                .filter(|p| p.primary == key.primary && **p != key)
                .count();
            if stored_others + pending_others >= cfg.max_secondary_entries {
                return None;
            }
        }
        if !guard.make_room(cost) {
            return None;
        }
        guard.reserved += cost;
        guard.pending.insert(key.clone());
        let bucket = guard.bucket(&key.primary);
        drop(guard);

        Some(Writer {
            inner,
            bucket,
            key,
            headers,
            etag: etag.map(Vec::into_boxed_slice),
            last_modified,
            initial_age,
            response_time: now,
            lifetime,
            content_length,
            max_object_size: cfg.max_object_size,
            header_bytes,
            head_cost: cost,
            reserved: cost,
            body: Vec::new(),
            state: WriterState::Open,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterState {
    Open,
    Done,
    Abandoned,
}

/// Streams one response body into the cache. Dropping it without `finish` abandons it.
pub struct Writer {
    inner: Rc<RefCell<Inner>>,
    bucket: u64,
    key: PendingKey,
    headers: Vec<Header>,
    etag: Option<Box<[u8]>>,
    last_modified: Option<u64>,
    initial_age: u64,
    response_time: u64,
    lifetime: u64,
    content_length: Option<u64>,
    max_object_size: usize,
    header_bytes: usize,
    head_cost: usize,
    /// Budget currently reserved for this writer: head cost plus body bytes so far.
    reserved: usize,
    body: Vec<u8>,
    state: WriterState,
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("state", &self.state)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl Writer {
    /// Appends a body chunk. Returns `false` once the writer is abandoned (the object is
    /// too large, the budget has no room, or a length check failed). Abandoned writers
    /// release their memory at once and never insert an entry.
    pub fn body(&mut self, chunk: &[u8]) -> bool {
        if self.state != WriterState::Open {
            return false;
        }
        let new_len = self.body.len() + chunk.len();
        let object_size = self.header_bytes.saturating_add(new_len);
        let too_long = self.content_length.is_some_and(|cl| new_len as u64 > cl);
        if object_size > self.max_object_size || too_long {
            self.release();
            return false;
        }
        {
            let mut inner = self.inner.borrow_mut();
            if !inner.make_room(chunk.len()) {
                drop(inner);
                self.release();
                return false;
            }
            inner.reserved += chunk.len();
        }
        self.reserved += chunk.len();
        self.body.extend_from_slice(chunk);
        true
    }

    /// Inserts the entry if the body is complete and the response is still fresh at
    /// `now`. Returns `true` when the entry was stored.
    pub fn finish(mut self, now: u64) -> bool {
        if self.state != WriterState::Open {
            return false;
        }
        if self
            .content_length
            .is_some_and(|cl| cl != self.body.len() as u64)
        {
            self.release();
            return false;
        }
        if policy::current_age(self.initial_age, self.response_time, now) >= self.lifetime {
            self.release();
            return false;
        }

        let body: Rc<[u8]> = Rc::from(std::mem::take(&mut self.body));
        let headers = std::mem::take(&mut self.headers);
        let cost = self.head_cost + body.len();
        debug_assert_eq!(cost, self.reserved, "reservation matches the entry's cost");
        let entry = Entry {
            bucket: self.bucket,
            primary: self.key.primary.clone(),
            vary: self.key.vary,
            variant: self.key.variant.clone(),
            headers,
            body,
            initial_age: self.initial_age,
            response_time: self.response_time,
            lifetime: self.lifetime,
            etag: self.etag.take(),
            last_modified: self.last_modified,
            cost,
        };

        let mut inner = self.inner.borrow_mut();
        inner.reserved -= self.reserved;
        self.reserved = 0;
        inner.pending.remove(&self.key);
        // A fresh response replaces the stored one for the same variant.
        let (vary, variant) = (self.key.vary, self.key.variant.clone());
        inner.remove_matching(self.bucket, &self.key.primary, |e| {
            e.vary == vary && e.variant == variant
        });
        inner.store.insert(entry);
        inner.counters.stores += 1;
        drop(inner);
        self.state = WriterState::Done;
        true
    }

    /// Gives back the reservation and forgets the key. Idempotent.
    fn release(&mut self) {
        if self.state != WriterState::Open {
            return;
        }
        let mut inner = self.inner.borrow_mut();
        inner.reserved -= self.reserved;
        inner.pending.remove(&self.key);
        inner.counters.abandoned += 1;
        drop(inner);
        self.reserved = 0;
        self.body = Vec::new();
        self.state = WriterState::Abandoned;
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.release();
    }
}
