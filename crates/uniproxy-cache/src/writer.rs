//! The way into the cache: a ticket for a request that has missed, and the writer that takes the
//! answer to it, for the memory, the disk, or both, and for those who wait for it.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;
use std::sync::Arc;

use crate::cache::{Inner, PendingKey};
use crate::disk::{Asked, Candidate, Saving, Stored};
use crate::flight::{Coming, Keeps, Lead};
use crate::old::Old;
use crate::policy::{self, Decision, RequestInfo};
use crate::shown::{Shown, Validators};
use crate::slice::Slice;
use crate::store::{Entry, head_cost};
use crate::view::ResponseView;

/// Permission to store the response to one missed request. (Of two copies one can store it.)
#[derive(Clone)]
pub struct StoreTicket {
    pub(crate) inner: Rc<RefCell<Inner>>,
    pub(crate) info: RequestInfo,
    pub(crate) asked: u64,
    /// The disk was asked, too, or would take the answer.
    pub(crate) disk: Option<Asked>,
    /// What there is, and is not fresh any more.
    pub(crate) old: Option<Old>,
    /// How the server names the version, if that is known better than from what is stored.
    pub(crate) origin: Option<Validators>,
    /// It is for a part of the answer.
    pub(crate) slice: Option<Slice>,
}

impl fmt::Debug for StoreTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreTicket").field("old", &self.old).finish_non_exhaustive()
    }
}

/// An answer that is not stored.
#[derive(Debug)]
pub struct Refused {
    pub lead: Lead,
    /// The next one will not be, either.
    pub lasts: bool,
    /// A piece was asked for, and the server has sent the whole answer: this one is stored, without any help for the
    /// others.
    pub whole: Option<Box<Writer>>,
}

impl StoreTicket {
    /// The file on the disk that may answer the request. `only_fresh`: there is a past one already.
    pub(crate) fn on_disk(&self, now: u64) -> Option<Candidate> {
        let asked = self.disk.as_ref().filter(|_| self.info.may_lookup)?;
        asked.find(&self.info, now, self.old.is_some())
    }

    /// Takes down how the server names the version that it sends, before anybody changes the fields. (What the
    /// client gets may be called something else, or nothing.)
    pub fn comes_as<'a>(&mut self, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) {
        self.origin = Some(Validators::of(fields));
    }

    /// Decides from the origin response head whether to store it. Returns a writer to
    /// receive the body, or `None` when the response must not be cached or other writers
    /// already hold this key (the response then passes through uncached).
    pub fn accept_head(self, resp: &ResponseView<'_>, now: u64) -> Option<Writer> {
        let decision = self.decide(resp, now)?;
        self.begin(decision, now, None).ok()
    }

    /// The same for an answer that others wait for: they are told what has come of it.
    pub fn accept_for_all(mut self, resp: &ResponseView<'_>, now: u64, lead: Lead) -> Result<Writer, Refused> {
        if let Some(decision) = self.decide(resp, now) {
            return self.begin(decision, now, Some(lead)).map_err(|lead| Refused { lead: lead.expect("it was given"), lasts: false, whole: None });
        }
        if self.slice.is_some() && resp.status != 206 {
            return Err(self.not_in_pieces(resp, now, lead));
        }
        // (An error says nothing about the next answer, nor about the one before.)
        let lasts = resp.status < 500;
        if lasts {
            self.forget_old();
        }
        Err(Refused { lead, lasts, whole: None })
    }

    pub(crate) fn decide(&self, resp: &ResponseView<'_>, now: u64) -> Option<Decision> {
        let cfg = self.inner.borrow().cfg;
        let of_disk = self.disk.as_ref().map_or(0, |asked| asked.disk.max_object());
        let most = of_disk.max(cfg.max_object_size as u64);
        let origin = self.origin.clone().unwrap_or_else(|| Validators::of(resp.headers.iter().copied()));
        let mut decision = policy::evaluate(&cfg, resp, now, self.info.authorization, most, origin)?;
        match (&self.slice, resp.status) {
            (Some(slice), 206) => decision.content_length = Some(slice.length_of(&decision)?),
            (None, 206) | (Some(_), _) => return None,
            _ => {}
        }
        Some(decision)
    }

    fn begin(self, decision: Decision, now: u64, lead: Option<Lead>) -> Result<Writer, Option<Lead>> {
        if let Some(flights) = &self.inner.borrow().flights {
            flights.is_for_all(&self.key(0), now);
        }
        let StoreTicket { inner, info, asked, disk, .. } = self;
        let flight = lead.as_ref().map(|lead| lead.flight().clone());
        let Decision { shown, vary, content_length, header_bytes } = decision;
        let shown = Arc::new(shown);
        let saving = disk.and_then(|asked| asked.begin(&info, (&shown, vary), header_bytes, content_length, flight));
        let what = Taking { shown: shown.clone(), vary, content_length, header_bytes };
        let memory = InMemory::new(inner, &info, what, asked);
        if memory.is_none() && saving.is_none() {
            return Err(lead);
        }
        if let Some(lead) = &lead {
            let coming = Coming { shown, vary, variant: info.variants.encode(vary).into_boxed_slice(), len: content_length };
            lead.comes(coming, if memory.is_some() { Keeps::All } else { Keeps::Unwritten }, now);
        }
        Ok(Writer { memory, disk: saving, lead, content_length, header_bytes, len: 0 })
    }

    /// Keeps an answer from the disk in memory, if it was read whole and there is a place for it.
    pub(crate) fn keep(self, stored: &Stored, now: u64) -> Option<Rc<[u8]>> {
        let body = stored.body.as_ref()?;
        self.keep_all((&stored.shown, stored.head.vary), body, now)
    }

    /// Keeps a whole answer in memory, if there is a place for it, and no better one.
    pub(crate) fn keep_all(self, (shown, vary): (&Arc<Shown>, u8), body: &[u8], now: u64) -> Option<Rc<[u8]>> {
        let header_bytes = shown.headers.iter().map(|h| h.name.len() + h.value.len()).sum();
        let what = Taking { shown: shown.clone(), vary, content_length: Some(body.len() as u64), header_bytes };
        let mut memory = InMemory::new(self.inner, &self.info, what, self.asked)?;
        if !memory.reserve(body.len()) {
            return None;
        }
        memory.finish(now, body.into())
    }
}

/// Streams one response body into the cache. Dropping it without `finish` abandons it.
pub struct Writer {
    memory: Option<InMemory>,
    disk: Option<Saving>,
    /// The others who read it. What is for the memory is with them until it is whole.
    lead: Option<Lead>,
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
    ///
    /// With others who read it, the bytes go to them even when the answer is not stored any more.
    pub fn body(&mut self, chunk: &[u8]) -> bool {
        self.len = self.len.saturating_add(chunk.len() as u64);
        if self.content_length.is_some_and(|told| self.len > told) {
            (self.memory, self.disk, self.lead) = (None, None, None);
            return false;
        }
        let size = self.len.saturating_add(self.header_bytes as u64);
        if self.memory.as_mut().is_some_and(|memory| !memory.body(chunk, self.lead.is_none())) {
            self.memory = None;
        }
        if self.disk.as_mut().is_some_and(|disk| size > disk.max_object() || !disk.body(chunk)) {
            self.disk = None;
        }
        if let Some(lead) = &self.lead {
            let keeps = match (&self.memory, &self.disk) {
                (Some(_), _) => Keeps::All,
                (None, Some(_)) => Keeps::Unwritten,
                (None, None) => Keeps::Window,
            };
            lead.push(chunk, keeps);
        }
        self.is_kept() || self.lead.is_some()
    }

    /// Whether the answer still has a place, in memory or on the disk.
    pub fn is_kept(&self) -> bool {
        self.memory.is_some() || self.disk.is_some()
    }

    /// Inserts the entry if the body is complete and the response is still fresh at
    /// `now`. Returns `true` when the entry was stored in memory, or is on its way to the disk.
    pub fn finish(self, now: u64) -> bool {
        let Writer { memory, disk, lead, content_length, len, .. } = self;
        if content_length.is_some_and(|told| told != len) {
            return false;
        }
        let in_memory = memory.is_some_and(|mut memory| {
            let body = match &lead {
                Some(lead) => lead.body(),
                None => Some(std::mem::take(&mut memory.body)),
            };
            body.is_some_and(|body| memory.finish(now, body.into()).is_some())
        });
        if let Some(lead) = &lead {
            lead.is_over();
        }
        // (Who comes until the file is there joins those who read it now.)
        let on_disk = disk.is_some_and(|disk| disk.finish(now, lead));
        in_memory || on_disk
    }
}

/// What is about to be stored in memory.
struct Taking {
    shown: Arc<Shown>,
    vary: u8,
    content_length: Option<u64>,
    header_bytes: usize,
}

/// An answer on its way into the memory of this thread.
struct InMemory {
    inner: Rc<RefCell<Inner>>,
    bucket: u64,
    key: PendingKey,
    shown: Arc<Shown>,
    asked: u64,
    max_object_size: usize,
    header_bytes: usize,
    /// Budget currently reserved for this writer: head cost plus body bytes so far.
    reserved: usize,
    head_cost: usize,
    body: Vec<u8>,
    /// It was stored.
    done: bool,
}

impl InMemory {
    fn new(inner: Rc<RefCell<Inner>>, info: &RequestInfo, what: Taking, asked: u64) -> Option<InMemory> {
        let cfg = inner.borrow().cfg;
        let Taking { shown, vary, content_length, header_bytes } = what;
        let told = (header_bytes as u64).saturating_add(content_length.unwrap_or(0));
        if told > cfg.max_object_size as u64 {
            return None;
        }
        let key = PendingKey {
            primary: info.primary.key.clone().into_boxed_slice(),
            vary,
            variant: info.variants.encode(vary).into_boxed_slice(),
        };
        let cost = head_cost(key.primary.len(), key.variant.len(), &shown.headers);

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

        let max_object_size = cfg.max_object_size;
        Some(InMemory { inner, bucket, key, shown, asked, max_object_size, header_bytes, reserved: cost, head_cost: cost, body: Vec::new(), done: false })
    }

    /// False: there is no place for so much. It is of no use any more then.
    fn reserve(&mut self, more: usize) -> bool {
        let size = (self.reserved - self.head_cost).saturating_add(self.header_bytes).saturating_add(more);
        if size > self.max_object_size {
            return false;
        }
        let mut inner = self.inner.borrow_mut();
        if !inner.make_room(more) {
            return false;
        }
        inner.reserved += more;
        self.reserved += more;
        true
    }

    /// The same for the next bytes, which are kept here, or by somebody else until then.
    fn body(&mut self, chunk: &[u8], here: bool) -> bool {
        let has_room = self.reserve(chunk.len());
        if has_room && here {
            self.body.extend_from_slice(chunk);
        }
        has_room
    }

    /// Inserts the entry, unless it is of no use any more or the resource has changed meanwhile.
    fn finish(mut self, now: u64, body: Rc<[u8]>) -> Option<Rc<[u8]>> {
        let has_changed = self.inner.borrow().forgotten.has_changed(self.bucket, self.asked);
        if has_changed || self.shown.age(now) >= self.shown.life.kept {
            return None;
        }
        let cost = self.head_cost + body.len();
        debug_assert_eq!(cost, self.reserved, "reservation matches the entry's cost");
        let entry = Entry {
            bucket: self.bucket,
            primary: self.key.primary.clone(),
            vary: self.key.vary,
            variant: self.key.variant.clone(),
            shown: self.shown.clone(),
            body: Rc::clone(&body),
            asked: self.asked,
            cost,
        };

        let mut guard = self.inner.borrow_mut();
        let inner = &mut *guard;
        inner.reserved -= self.reserved;
        inner.pending.remove(&self.key);
        // A fresh response replaces the stored one for the same variant, those that tell what the
        // resource varies on in another way, and any variants of no use any more so stale slots
        // never evict fresh ones. The remaining variants keep their places, except the one that
        // nobody has asked for longest when there are still too many.
        let PendingKey { primary, vary, variant } = &self.key;
        let forgotten = &inner.forgotten;
        inner.store.remove_all(self.bucket, |e| {
            e.primary == *primary && (e.vary != *vary || e.variant == *variant || e.shown.age(now) >= e.shown.life.kept || forgotten.has_changed(e.bucket, e.asked))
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
