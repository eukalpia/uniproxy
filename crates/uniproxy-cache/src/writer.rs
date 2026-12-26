//! The way into the cache: a ticket for a request that has missed, and the writer that takes the
//! answer to it, for the memory, the disk, or both.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use crate::cache::{Inner, PendingKey};
use crate::disk::{Asked, Candidate, Saving, Stored};
use crate::policy::{self, Decision, RequestInfo};
use crate::store::{Entry, head_cost};
use crate::view::{Header, ResponseView};

/// Permission to store the response to one missed request.
pub struct StoreTicket {
    pub(crate) inner: Rc<RefCell<Inner>>,
    pub(crate) info: RequestInfo,
    pub(crate) asked: u64,
    /// The disk was asked, too, or would take the answer.
    pub(crate) disk: Option<Asked>,
}

impl fmt::Debug for StoreTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreTicket").finish_non_exhaustive()
    }
}

impl StoreTicket {
    /// The file on the disk that may answer the request.
    pub(crate) fn on_disk(&self, now: u64) -> Option<Candidate> {
        let asked = self.disk.as_ref().filter(|_| self.info.may_lookup)?;
        asked.find(&self.info, now)
    }

    /// Decides from the origin response head whether to store it. Returns a writer to
    /// receive the body, or `None` when the response must not be cached or other writers
    /// already hold this key (the response then passes through uncached).
    pub fn accept_head(self, resp: &ResponseView<'_>, now: u64) -> Option<Writer> {
        let StoreTicket { inner, info, asked, disk } = self;
        let cfg = inner.borrow().cfg;
        let most = disk.as_ref().map_or(0, |asked| asked.disk.max_object()).max(cfg.max_object_size as u64);
        let decision = policy::evaluate(&cfg, resp, now, info.authorization, most)?;
        let saving = disk.and_then(|asked| asked.begin(&info, &decision, now));
        let (content_length, header_bytes) = (decision.content_length, decision.header_bytes);
        let memory = InMemory::new(inner, &info, decision, asked, now);
        (memory.is_some() || saving.is_some()).then_some(Writer { memory, disk: saving, content_length, header_bytes, len: 0 })
    }

    /// Keeps an answer from the disk in memory, if it was read whole and there is a place for it.
    pub(crate) fn keep(self, stored: &Stored, now: u64) -> Option<Rc<[u8]>> {
        let (body, head) = (stored.body.as_ref()?, &stored.head);
        let decision = Decision {
            headers: head.headers.clone(),
            etag: stored.etag.clone(),
            last_modified: stored.last_modified,
            vary: head.vary,
            initial_age: head.initial_age,
            lifetime: head.lifetime.min(self.inner.borrow().cfg.max_age),
            content_length: Some(head.len),
            header_bytes: head.headers.iter().map(|h| h.name.len() + h.value.len()).sum(),
        };
        let mut memory = InMemory::new(self.inner, &self.info, decision, self.asked, head.response_time)?;
        if !memory.body(body) {
            return None;
        }
        memory.finish(now)
    }
}

/// Streams one response body into the cache. Dropping it without `finish` abandons it.
pub struct Writer {
    memory: Option<InMemory>,
    disk: Option<Saving>,
    content_length: Option<u64>,
    header_bytes: usize,
    /// Bytes of the body so far.
    len: u64,
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer").field("body_len", &self.len).finish_non_exhaustive()
    }
}

impl Writer {
    /// Appends a body chunk. Returns `false` once the writer is abandoned (the object is
    /// too large, the budget has no room, or a length check failed). Abandoned writers
    /// release their memory at once and never insert an entry.
    pub fn body(&mut self, chunk: &[u8]) -> bool {
        self.len = self.len.saturating_add(chunk.len() as u64);
        if self.content_length.is_some_and(|told| self.len > told) {
            (self.memory, self.disk) = (None, None);
            return false;
        }
        let size = self.len.saturating_add(self.header_bytes as u64);
        if self.memory.as_mut().is_some_and(|memory| !memory.body(chunk)) {
            self.memory = None;
        }
        if self.disk.as_mut().is_some_and(|disk| size > disk.max_object() || !disk.body(chunk)) {
            self.disk = None;
        }
        self.memory.is_some() || self.disk.is_some()
    }

    /// Inserts the entry if the body is complete and the response is still fresh at
    /// `now`. Returns `true` when the entry was stored in memory, or is on its way to the disk.
    pub fn finish(self, now: u64) -> bool {
        let Writer { memory, disk, content_length, len, .. } = self;
        if content_length.is_some_and(|told| told != len) {
            return false;
        }
        let in_memory = memory.is_some_and(|memory| memory.finish(now).is_some());
        let on_disk = disk.is_some_and(|disk| disk.finish(now));
        in_memory || on_disk
    }
}

/// An answer on its way into the memory of this thread.
struct InMemory {
    inner: Rc<RefCell<Inner>>,
    bucket: u64,
    key: PendingKey,
    headers: Vec<Header>,
    etag: Option<Box<[u8]>>,
    last_modified: Option<u64>,
    initial_age: u64,
    asked: u64,
    response_time: u64,
    lifetime: u64,
    max_object_size: usize,
    header_bytes: usize,
    head_cost: usize,
    /// Budget currently reserved for this writer: head cost plus body bytes so far.
    reserved: usize,
    body: Vec<u8>,
    /// It was stored.
    done: bool,
}

impl InMemory {
    fn new(inner: Rc<RefCell<Inner>>, info: &RequestInfo, decision: Decision, asked: u64, response_time: u64) -> Option<InMemory> {
        let cfg = inner.borrow().cfg;
        let Decision { headers, etag, last_modified, vary, initial_age, lifetime, content_length, header_bytes } = decision;
        let told = (header_bytes as u64).saturating_add(content_length.unwrap_or(0));
        if told > cfg.max_object_size as u64 {
            return None;
        }
        let key = PendingKey {
            primary: info.primary.key.clone().into_boxed_slice(),
            vary,
            variant: info.variants.encode(vary).into_boxed_slice(),
        };
        let cost = head_cost(key.primary.len(), key.variant.len(), &headers);

        let mut guard = inner.borrow_mut();
        let bucket = guard.bucket(&info.primary);
        if guard.pending.contains(&key) || guard.forgotten.has_changed(bucket, asked) {
            return None;
        }
        if vary != 0 {
            let others = guard.pending.iter().filter(|p| p.primary == key.primary).count();
            if others >= cfg.max_secondary_entries {
                return None;
            }
        }
        if !guard.make_room(cost) {
            return None;
        }
        guard.reserved += cost;
        guard.pending.insert(key.clone());
        drop(guard);

        Some(InMemory {
            inner,
            bucket,
            key,
            headers,
            etag: etag.map(Vec::into_boxed_slice),
            last_modified,
            initial_age,
            asked,
            response_time,
            lifetime,
            max_object_size: cfg.max_object_size,
            header_bytes,
            head_cost: cost,
            reserved: cost,
            body: Vec::new(),
            done: false,
        })
    }

    /// False: there is no place for so much. It is of no use any more then.
    fn body(&mut self, chunk: &[u8]) -> bool {
        let size = self.header_bytes.saturating_add(self.body.len()).saturating_add(chunk.len());
        if size > self.max_object_size {
            return false;
        }
        let mut inner = self.inner.borrow_mut();
        if !inner.make_room(chunk.len()) {
            return false;
        }
        inner.reserved += chunk.len();
        self.reserved += chunk.len();
        self.body.extend_from_slice(chunk);
        true
    }

    /// Inserts the entry, unless it has become old or the resource has changed meanwhile.
    fn finish(mut self, now: u64) -> Option<Rc<[u8]>> {
        let has_changed = self.inner.borrow().forgotten.has_changed(self.bucket, self.asked);
        if has_changed || policy::current_age(self.initial_age, self.response_time, now) >= self.lifetime {
            return None;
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
            body: Rc::clone(&body),
            initial_age: self.initial_age,
            asked: self.asked,
            response_time: self.response_time,
            lifetime: self.lifetime,
            etag: self.etag.take(),
            last_modified: self.last_modified,
            cost,
        };

        let mut guard = self.inner.borrow_mut();
        let inner = &mut *guard;
        inner.reserved -= self.reserved;
        inner.pending.remove(&self.key);
        // A fresh response replaces the stored one for the same variant, those that tell what the
        // resource varies on in another way, and any expired or forgotten variants so stale slots
        // never evict fresh ones. The remaining variants keep their places, except the one that
        // nobody has asked for longest when there are still too many.
        let PendingKey { primary, vary, variant } = &self.key;
        let forgotten = &inner.forgotten;
        inner.store.remove_all(self.bucket, |e| {
            e.primary == *primary
                && (e.vary != *vary
                    || e.variant == *variant
                    || policy::current_age(e.initial_age, e.response_time, now) >= e.lifetime
                    || forgotten.has_changed(e.bucket, e.asked))
        });
        let others = inner.store.find(self.bucket, primary);
        if others.len() >= inner.cfg.max_secondary_entries
            && let Some(id) = inner.store.least_used(&others)
        {
            inner.store.remove(id);
            inner.counters.evictions += 1;
        }
        inner.store.insert(entry);
        inner.counters.stores += 1;
        drop(guard);
        (self.reserved, self.done) = (0, true);
        Some(body)
    }
}

/// What was not finished gives back the reservation and forgets the key.
impl Drop for InMemory {
    fn drop(&mut self) {
        if !self.done {
            let mut inner = self.inner.borrow_mut();
            inner.reserved -= self.reserved;
            inner.pending.remove(&self.key);
            inner.counters.abandoned += 1;
        }
    }
}
