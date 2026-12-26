//! What is on the disk, as this process knows it: a few numbers for each file, in memory.
//!
//! All threads ask here, so it is in parts with a lock each, which is held for a lookup and never
//! while anybody waits for a disk. The files that have not been asked for longest go first, over all
//! the parts together.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use uniproxy_io::file::{File, Stat};

use super::name::{Name, Place};
use super::read::Stored;
use crate::forgotten::Forgotten;

const SHARDS: usize = 16;
const NIL: u32 = u32::MAX;
/// Files of one resource: the scopes and the variants of a URL that somebody asks for in many ways
/// must not make every lookup of it long.
const MOST_OF_ONE: usize = 128;
/// The same if large files are stored in pieces: a video of 4 GB has a thousand of 4 MB. Whoever asks for a
/// piece goes through them once.
const MOST_IN_PIECES: usize = 4096;

/// A file that the index does not know any more, and which has to go.
#[derive(Debug, Clone)]
pub(super) struct Gone {
    pub name: Name,
    pub meant: Meant,
}

/// Which file was meant: another process may have given the name to a new one by now.
#[derive(Debug, Clone)]
pub(super) enum Meant {
    /// Whichever has the name.
    Any,
    /// As the index knew it.
    Known(Which),
    /// As the directory had it.
    Listed(Stat),
    /// This one. As long as it is open no other file gets its number.
    Open(Arc<File>),
}

impl Meant {
    /// Whether it is the one that has the name now.
    pub fn is(&self, now: &Stat) -> bool {
        match self {
            Meant::Any => true,
            Meant::Known(which) => *which == (now.inode, now.len),
            Meant::Listed(then) => (then.inode, then.len, then.modified) == (now.inode, now.len, now.modified),
            Meant::Open(file) => file.facts().inode == now.inode,
        }
    }
}

/// The inode of a file, and its length.
pub(super) type Which = (u64, u64);

/// What is known of a file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Known {
    pub name: Name,
    pub inode: u64,
    pub len: u64,
    /// The bytes that it takes on the disk.
    pub takes: u64,
    /// For a file that was found on the disk, until when it is of use: whether it is fresh as long as that is
    /// seen when it is read.
    pub fresh_until: u64,
    /// So many seconds more it is of use.
    pub keeps: u32,
    /// When the server was asked for it, for `Forgotten`.
    pub asked: u64,
    /// This process has written it, or has compared its body with the checksum. (The files of an earlier one
    /// may have been there when the machine lost its power.)
    pub checked: bool,
}

struct Slot {
    known: Known,
    /// The number of its last use.
    used: u64,
    /// It is being sent to somebody: whoever comes now need not open it again.
    open: Weak<Stored>,
    newer: u32,
    older: u32,
    /// The next one of the same resource.
    next: u32,
}

struct Shard {
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    /// The first one of each resource.
    first: HashMap<u128, u32>,
    newest: u32,
    oldest: u32,
}

impl Default for Shard {
    fn default() -> Shard {
        Shard { slots: Vec::new(), free: Vec::new(), first: HashMap::new(), newest: NIL, oldest: NIL }
    }
}

impl Shard {
    fn slot(&self, id: u32) -> Option<&Slot> {
        self.slots.get(id as usize)?.as_ref()
    }

    fn slot_mut(&mut self, id: u32) -> Option<&mut Slot> {
        self.slots.get_mut(id as usize)?.as_mut()
    }

    /// The files of `resource`.
    fn of(&self, resource: u128) -> impl Iterator<Item = (u32, &Slot)> + '_ {
        let mut at = self.first.get(&resource).copied().unwrap_or(NIL);
        std::iter::from_fn(move || {
            let (id, slot) = (at, self.slot(at)?);
            at = slot.next;
            Some((id, slot))
        })
    }

    fn named(&self, name: Name) -> Option<u32> {
        self.of(name.place.resource).find(|(_, slot)| slot.known.name == name).map(|(id, _)| id)
    }

    fn unlink(&mut self, id: u32) {
        let Some((newer, older)) = self.slot(id).map(|s| (s.newer, s.older)) else { return };
        match self.slot_mut(newer) {
            Some(slot) => slot.older = older,
            None => self.newest = older,
        }
        match self.slot_mut(older) {
            Some(slot) => slot.newer = newer,
            None => self.oldest = newer,
        }
    }

    fn link_newest(&mut self, id: u32) {
        let before = std::mem::replace(&mut self.newest, id);
        if let Some(slot) = self.slot_mut(id) {
            (slot.newer, slot.older) = (NIL, before);
        }
        match self.slot_mut(before) {
            Some(slot) => slot.newer = id,
            None => self.oldest = id,
        }
    }

    fn link_oldest(&mut self, id: u32) {
        let before = std::mem::replace(&mut self.oldest, id);
        if let Some(slot) = self.slot_mut(id) {
            (slot.newer, slot.older) = (before, NIL);
        }
        match self.slot_mut(before) {
            Some(slot) => slot.older = id,
            None => self.newest = id,
        }
    }

    fn remove(&mut self, id: u32) -> Option<Known> {
        self.unlink(id);
        let slot = self.slots.get_mut(id as usize)?.take()?;
        let resource = slot.known.name.place.resource;
        let before = self.of(resource).find(|(_, s)| s.next == id).map(|(id, _)| id);
        match before.and_then(|before| self.slot_mut(before)) {
            Some(before) => before.next = slot.next,
            // It was the first.
            None if slot.next == NIL => drop(self.first.remove(&resource)),
            None => drop(self.first.insert(resource, slot.next)),
        }
        self.free.push(id);
        Some(slot.known)
    }

    fn insert(&mut self, known: Known, used: Option<u64>) {
        let resource = known.name.place.resource;
        let next = self.first.get(&resource).copied().unwrap_or(NIL);
        let slot = Slot { known, used: used.unwrap_or(0), open: Weak::new(), newer: NIL, older: NIL, next };
        let id = match self.free.pop() {
            Some(id) => id,
            None => {
                self.slots.push(None);
                // (There are fewer than a million files: `MOST_FILES`.)
                u32::try_from(self.slots.len() - 1).unwrap_or(NIL)
            }
        };
        let Some(place) = self.slots.get_mut(id as usize) else { return };
        *place = Some(slot);
        self.first.insert(resource, id);
        match used {
            Some(_) => self.link_newest(id),
            None => self.link_oldest(id),
        }
    }
}

/// How a new file takes the place of others.
pub(super) struct Rules<'a> {
    pub now: u64,
    /// So many variants of an answer are kept.
    pub variants: usize,
    /// Large files are stored in pieces.
    pub in_pieces: bool,
    /// Which resources have changed, by [`change_of`].
    pub changes: &'a Forgotten,
}

/// Under which number a resource is in `changes`: nobody outside can tell which others have the same.
pub(super) fn change_of(resource: u128, changes: &Forgotten) -> u64 {
    changes.hash(&resource.to_ne_bytes())
}

impl Known {
    /// Which file it is. (The number alone does not say it: Linux gives that of a file which has gone to the next one.)
    pub fn which(&self) -> Which {
        (self.inode, self.len)
    }

    /// Whether this is still what was known as `was`. (Two files may have the same number and length, one after the
    /// other, but are not asked for and of use at the same time.)
    pub fn is_still(&self, was: &Known) -> bool {
        (self.which(), self.asked, self.fresh_until, self.keeps) == (was.which(), was.asked, was.fresh_until, was.keeps)
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        now < self.fresh_until
    }
}

impl Rules<'_> {
    /// It is of no use any more.
    fn is_past(&self, known: &Known) -> bool {
        known.fresh_until.saturating_add(u64::from(known.keeps)) <= self.now || self.changes.has_changed(change_of(known.name.place.resource, self.changes), known.asked)
    }
}

impl Rules<'_> {
    fn most_of_one(&self) -> usize {
        if self.in_pieces { MOST_IN_PIECES } else { MOST_OF_ONE }
    }
}

pub(super) struct Index {
    shards: [Mutex<Shard>; SHARDS],
    /// What the files take, and what is kept for those that are being written.
    bytes: AtomicU64,
    /// That for those which are being written.
    reserved: AtomicU64,
    files: AtomicUsize,
    uses: AtomicU64,
}

impl Index {
    pub fn new() -> Index {
        Index { shards: Default::default(), bytes: AtomicU64::new(0), reserved: AtomicU64::new(0), files: AtomicUsize::new(0), uses: AtomicU64::new(0) }
    }

    fn shard(&self, resource: u128) -> MutexGuard<'_, Shard> {
        // (The first bytes choose the directory; these are others.)
        self.lock(resource as usize % SHARDS)
    }

    fn lock(&self, n: usize) -> MutexGuard<'_, Shard> {
        self.shards[n].lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_use(&self) -> u64 {
        self.uses.fetch_add(1, Relaxed) + 1
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Relaxed)
    }

    pub fn files(&self) -> usize {
        self.files.load(Relaxed)
    }

    fn counted(&self, known: Known) -> Gone {
        self.bytes.fetch_sub(known.takes, Relaxed);
        self.files.fetch_sub(1, Relaxed);
        Gone { name: known.name, meant: Meant::Known(known.which()) }
    }

    /// The file for a request, a fresh one if there is any, and what is open of it. `variant_of` tells the variant of the
    /// request for what an answer varies on. Those that are not good any more go to `gone`.
    pub fn find(&self, place: Place, rules: &Rules<'_>, variant_of: impl Fn(u8) -> u64, gone: &mut Vec<Gone>) -> Option<(Known, Option<Arc<Stored>>)> {
        let mut shard = self.shard(place.resource);
        shard.first.get(&place.resource)?;
        let (mut chosen, mut old): (Option<(u32, (Known, _))>, _) = (None, Vec::new());
        // Most answers vary on nothing, or all of a resource on the same.
        let mut variant = (0, None);
        for (id, slot) in shard.of(place.resource) {
            let known = &slot.known;
            if known.name.place.scope != place.scope {
                continue;
            }
            let vary = known.name.vary;
            if variant.1.is_none() || variant.0 != vary {
                variant = (vary, Some(variant_of(vary)));
            }
            if variant.1 != Some(known.name.variant) {
                continue;
            }
            if rules.is_past(known) {
                old.push(id);
                continue;
            }
            let is_better = |than: &(u32, (Known, _))| known.fresh_until > than.1.0.fresh_until;
            if chosen.as_ref().is_none_or(is_better) {
                chosen = Some((id, (*known, slot.open.upgrade())));
            }
            if known.is_fresh(rules.now) {
                break;
            }
        }
        gone.extend(old.into_iter().filter_map(|id| shard.remove(id)).map(|known| self.counted(known)));
        let (id, found) = chosen?;
        let now = self.next_use();
        shard.unlink(id);
        shard.link_newest(id);
        if let Some(slot) = shard.slot_mut(id) {
            slot.used = now;
        }
        Some(found)
    }

    /// A file is open that was known as `was`. If something else is known by now, another file or another head, that is
    /// newer, and stays.
    pub fn opened(&self, was: &Known, stored: &Arc<Stored>) {
        let mut shard = self.shard(was.name.place.resource);
        let Some(slot) = shard.named(was.name).and_then(|id| shard.slot_mut(id)) else { return };
        let known = &mut slot.known;
        let facts = stored.file.facts();
        if known.which() == (facts.inode, facts.len) && (known.fresh_until, known.keeps) == (was.fresh_until, was.keeps) {
            known.checked |= stored.body.is_some();
            (known.fresh_until, known.keeps) = stored.until();
            slot.open = Arc::downgrade(stored);
        }
    }

    /// The file, which was `was`, has got a new head, and is what `now` says from now on. It is still open. False: it is
    /// not known any more.
    pub fn renewed(&self, was: Which, now: Known) -> bool {
        let mut shard = self.shard(now.name.place.resource);
        let Some(slot) = shard.named(now.name).and_then(|id| shard.slot_mut(id)).filter(|slot| slot.known.inode == now.inode) else { return false };
        self.bytes.fetch_add(now.takes, Relaxed);
        self.bytes.fetch_sub(slot.known.takes, Relaxed);
        slot.known = Known { checked: slot.known.checked && slot.known.which() == was, ..now };
        // (Who has it open goes on with what he knows.)
        slot.open = Weak::new();
        true
    }

    /// Another process has put the file `now` in the place of the file `was`: it is the one that counts from
    /// now on. What is known of it, or `None` if `was` is not what is known any more: whoever has changed that since has
    /// seen more than the caller.
    pub fn replaced(&self, was: Which, now: Known) -> Option<Known> {
        let mut shard = self.shard(now.name.place.resource);
        let slot = shard.named(now.name).and_then(|id| shard.slot_mut(id)).filter(|slot| slot.known.which() == was)?;
        self.bytes.fetch_add(now.takes, Relaxed);
        self.bytes.fetch_sub(slot.known.takes, Relaxed);
        slot.known = Known { asked: slot.known.asked, ..now };
        slot.open = Weak::new();
        Some(slot.known)
    }

    /// Which file is known as `name`.
    pub fn which(&self, name: Name) -> Option<Which> {
        let shard = self.shard(name.place.resource);
        shard.named(name).and_then(|id| shard.slot(id)).map(|slot| slot.known.which())
    }

    pub fn has(&self, name: Name) -> bool {
        self.which(name).is_some()
    }

    /// A file that has just been written. As in memory, it takes the place of the one before it, of
    /// those that tell what the answer varies on in another way, and of those that are not fresh.
    pub fn stored(&self, new: Known, rules: &Rules<'_>) -> Vec<Gone> {
        let (place, mut gone) = (new.name.place, Vec::new());
        let used = self.next_use();
        let mut shard = self.shard(place.resource);
        let mut same: Vec<(u32, u64)> = Vec::new();
        let (mut others, mut out) = (Vec::new(), Vec::new());
        for (id, slot) in shard.of(place.resource) {
            let known = &slot.known;
            let is_mine = known.name.place.scope == place.scope;
            if rules.is_past(known) || (is_mine && known.name.vary != new.name.vary) || known.name == new.name {
                out.push(id);
            } else if is_mine {
                same.push((id, slot.used));
            } else {
                others.push((id, slot.used));
            }
        }
        let least = |ids: &[(u32, u64)]| ids.iter().min_by_key(|(_, used)| *used).map(|(id, _)| *id);
        let too_many = if same.len() >= rules.variants { least(&same) } else { None };
        others.extend(same);
        out.extend(too_many.or_else(|| least(&others).filter(|_| others.len() >= rules.most_of_one())));
        for known in out.into_iter().filter_map(|id| shard.remove(id)) {
            let old = self.counted(known);
            // The new file has its name already: there is nothing left to remove.
            if old.name != new.name {
                gone.push(old);
            }
        }
        self.add(&mut shard, new, Some(used));
        gone
    }

    /// A file that was found on the disk. Nobody knows when it was last asked for: it is the first to
    /// go. False: it is known already, or there are too many of its resource.
    pub fn found(&self, known: Known, rules: &Rules<'_>) -> bool {
        let mut shard = self.shard(known.name.place.resource);
        let (mut n, mut is_known) = (0, false);
        for (_, slot) in shard.of(known.name.place.resource) {
            n += 1;
            is_known |= slot.known.name == known.name;
        }
        if is_known || n >= rules.most_of_one() {
            return false;
        }
        self.add(&mut shard, known, None);
        true
    }

    fn add(&self, shard: &mut Shard, known: Known, used: Option<u64>) {
        shard.insert(known, used);
        self.bytes.fetch_add(known.takes, Relaxed);
        self.files.fetch_add(1, Relaxed);
    }

    /// Forgets the file `name`, unless it is another one by now than the one that was meant.
    pub fn remove(&self, name: Name, is_meant: impl Fn(&Known) -> bool) {
        let mut shard = self.shard(name.place.resource);
        let id = shard.named(name).filter(|id| shard.slot(*id).is_some_and(|slot| is_meant(&slot.known)));
        if let Some(known) = id.and_then(|id| shard.remove(id)) {
            self.counted(known);
        }
    }

    /// Forgets the files of `resource` that `meant` tells of by when the server was asked for them.
    pub fn remove_all(&self, resource: u128, meant: impl Fn(u64) -> bool) -> Vec<Gone> {
        let mut shard = self.shard(resource);
        let ids: Vec<u32> = shard.of(resource).filter(|(_, s)| meant(s.known.asked)).map(|(id, _)| id).collect();
        ids.into_iter().filter_map(|id| shard.remove(id)).map(|known| self.counted(known)).collect()
    }

    /// Forgets the file that nobody has asked for longest.
    fn evict(&self) -> Option<Gone> {
        let mut last: Option<(u64, usize)> = None;
        for n in 0..SHARDS {
            let shard = self.lock(n);
            if let Some(slot) = shard.slot(shard.oldest)
                && last.is_none_or(|(used, _)| slot.used < used)
            {
                last = Some((slot.used, n));
            }
        }
        let mut shard = self.lock(last?.1);
        let oldest = shard.oldest;
        shard.remove(oldest).map(|known| self.counted(known))
    }

    /// Keeps `n` bytes for a file that is being written, so that all of them stay within `size`: the
    /// files that have to go for it are put to `gone`. False: there is no such room, whatever goes, and nothing does.
    pub fn reserve(&self, n: u64, size: u64, gone: &mut Vec<Gone>) -> bool {
        self.bytes.fetch_add(n, Relaxed);
        let reserved = self.reserved.fetch_add(n, Relaxed).saturating_add(n);
        if reserved <= size && self.shrink(size, usize::MAX, gone) {
            return true;
        }
        self.release(n);
        false
    }

    pub fn release(&self, n: u64) {
        self.reserved.fetch_sub(n, Relaxed);
        self.bytes.fetch_sub(n, Relaxed);
    }

    /// Makes files go until they are within `size` bytes and `files`. False: that is not to be had.
    pub fn shrink(&self, size: u64, files: usize, gone: &mut Vec<Gone>) -> bool {
        while self.bytes() > size || self.files() > files {
            match self.evict() {
                Some(one) => gone.push(one),
                None => return false,
            }
        }
        true
    }

    /// Forgets all.
    pub fn drain(&self) -> Vec<Gone> {
        let mut gone = Vec::new();
        for n in 0..SHARDS {
            let shard = std::mem::take(&mut *self.lock(n));
            gone.extend(shard.slots.into_iter().flatten().map(|slot| self.counted(slot.known)));
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(now: u64) -> Rules<'static> {
        static NONE: std::sync::LazyLock<Forgotten> = std::sync::LazyLock::new(Forgotten::new);
        Rules { now, variants: 3, in_pieces: false, changes: &NONE }
    }

    fn known(resource: u128, scope: u64, vary: u8, variant: u64, takes: u64) -> Known {
        Known { name: Name { place: Place { resource, scope }, vary, variant }, inode: 1, len: takes, takes, fresh_until: 100, keeps: 0, asked: 0, checked: true }
    }

    fn find(index: &Index, resource: u128, scope: u64, variant: u64, now: u64) -> Option<Name> {
        index.find(Place { resource, scope }, &rules(now), |vary| if vary == 0 { 0 } else { variant }, &mut Vec::new()).map(|(known, _)| known.name)
    }

    #[test]
    fn a_file_is_found_by_all_of_its_name() {
        let index = Index::new();
        let (a, b) = (known(1, 1, 0, 0, 10), known(17, 1, 1, 5, 20));
        assert!(index.stored(a, &rules(0)).is_empty() && index.stored(b, &rules(0)).is_empty());
        assert_eq!(find(&index, 1, 1, 0, 0), Some(a.name));
        assert_eq!(find(&index, 17, 1, 5, 0), Some(b.name));
        for (resource, scope, variant) in [(1, 2, 0), (2, 1, 0), (17, 1, 6), (33, 1, 5)] {
            assert_eq!(find(&index, resource, scope, variant, 0), None, "{resource} {scope} {variant}");
        }
        assert_eq!((index.files(), index.bytes()), (2, 30));
    }

    #[test]
    fn what_is_past_goes_when_it_is_met() {
        let index = Index::new();
        index.stored(known(1, 1, 0, 0, 10), &rules(0));
        let mut gone = Vec::new();
        assert!(index.find(Place { resource: 1, scope: 1 }, &rules(100), |_| 0, &mut gone).is_none());
        assert_eq!((gone.len(), index.files(), index.bytes()), (1, 0, 0));

        index.stored(known(1, 1, 0, 0, 10), &rules(0));
        let changes = Forgotten::new();
        changes.forget(change_of(1, &changes));
        let changed = Rules { changes: &changes, ..rules(0) };
        assert!(index.find(Place { resource: 1, scope: 1 }, &changed, |_| 0, &mut gone).is_none());
        assert_eq!((gone.len(), index.files()), (2, 0));
    }

    #[test]
    fn what_is_of_some_use_is_found_after_what_is_fresh() {
        let index = Index::new();
        let past = Known { fresh_until: 50, keeps: 100, ..known(1, 1, 0, 0, 10) };
        index.stored(past, &rules(0));
        assert_eq!(find(&index, 1, 1, 0, 60), Some(past.name));
        // Another process has stored it for everybody, and this one for a coding. Both are there.
        let fresh = Known { fresh_until: 200, ..known(1, 1, 1, 7, 10) };
        assert!(index.found(fresh, &rules(0)));
        assert_eq!(find(&index, 1, 1, 7, 60), Some(fresh.name));
        assert_eq!(find(&index, 1, 1, 8, 60), Some(past.name));
        assert_eq!(find(&index, 1, 1, 8, 149), Some(past.name));
        assert_eq!(find(&index, 1, 1, 8, 150), None);
        assert_eq!((index.files(), index.bytes()), (1, 10));
        // A new head: the same file is fresh again. Not if another one has the name by now.
        let again = Known { fresh_until: 300, keeps: 5, takes: 12, ..fresh };
        assert!(!index.renewed(fresh.which(), Known { inode: 9, ..again }) && index.renewed(fresh.which(), again));
        assert_eq!((find(&index, 1, 1, 7, 304), index.bytes()), (Some(fresh.name), 12));
        assert_eq!((find(&index, 1, 1, 7, 305), index.bytes()), (None, 0));
    }

    #[test]
    fn a_file_in_pieces_has_more_of_them() {
        let index = Index::new();
        let rules = Rules { in_pieces: true, ..rules(0) };
        for piece in 0..2 * MOST_IN_PIECES as u64 {
            index.stored(known(1, piece, 0, 0, 1), &rules);
        }
        assert_eq!(index.files(), MOST_IN_PIECES);
        assert_eq!(index.remove_all(1, |_| true).len(), MOST_IN_PIECES, "a change is of all of them");
    }

    #[test]
    fn a_new_file_takes_the_place_of_the_one_before_it() {
        let index = Index::new();
        index.stored(known(1, 1, 0, 0, 10), &rules(0));
        assert!(index.stored(known(1, 1, 0, 0, 30), &rules(0)).is_empty(), "the name is taken over, the file has gone");
        assert_eq!((index.files(), index.bytes()), (1, 30));
        // It varies now: what did not is for nobody any more. Another scope has nothing to do with it.
        index.stored(known(1, 2, 0, 0, 5), &rules(0));
        assert_eq!(index.stored(known(1, 1, 1, 7, 40), &rules(0)).len(), 1);
        assert_eq!((index.files(), index.bytes()), (2, 45));
        // Three variants at most: the one that nobody asks for goes.
        index.stored(known(1, 1, 1, 8, 1), &rules(0));
        index.stored(known(1, 1, 1, 9, 1), &rules(0));
        assert!(find(&index, 1, 1, 7, 0).is_some());
        let gone = index.stored(known(1, 1, 1, 10, 1), &rules(0));
        assert_eq!(gone.iter().map(|g| g.name.variant).collect::<Vec<_>>(), [8]);
        assert!(find(&index, 1, 2, 0, 0).is_some());
    }

    /// Two processes write under one name: what is counted, and removed, is the file that is there.
    #[test]
    fn a_file_of_another_process_takes_the_place_of_the_one_that_is_known() {
        let index = Index::new();
        let mine = known(1, 1, 0, 0, 10);
        let theirs = Known { inode: 2, len: 50, takes: 50, asked: 3, ..mine };
        assert!(index.replaced(mine.which(), theirs).is_none() && index.files() == 0, "nobody knows the first one");
        index.stored(mine, &rules(0));
        // When the server was asked for it nobody has told: not after the one before it.
        assert!(index.replaced(mine.which(), theirs).is_some_and(|now| (now.inode, now.asked) == (2, 0)));
        assert_eq!((index.bytes(), index.which(mine.name)), (50, Some((2, 50))));
        assert!(index.replaced(mine.which(), Known { inode: 3, takes: 70, ..mine }).is_none(), "who has looked before that comes too late");
        assert_eq!((index.bytes(), index.which(mine.name)), (50, Some((2, 50))));
        index.remove(mine.name, |now| now.is_still(&mine));
        assert_eq!(index.files(), 1, "that one has gone long ago");
        // The next one has got the number of the one before it.
        let next = Known { len: 90, takes: 90, checked: false, ..theirs };
        assert!(index.replaced(theirs.which(), next).is_some_and(|now| !now.checked) && index.bytes() == 90);
        assert!(matches!(index.remove_all(1, |_| true)[..], [Gone { meant: Meant::Known((2, 90)), .. }]));
        assert_eq!((index.files(), index.bytes()), (0, 0));
    }

    /// The next file has the number of the last one, and its length.
    #[test]
    fn who_comes_late_does_not_take_a_new_file_for_the_one_that_he_meant() {
        let index = Index::new();
        let old = known(1, 1, 0, 0, 10);
        for new in [Known { asked: 5, ..old }, Known { fresh_until: 130, ..old }, Known { keeps: 9, ..old }, Known { len: 11, ..old }] {
            index.stored(new, &rules(0));
            index.remove(old.name, |now| now.is_still(&old));
            assert_eq!(index.files(), 1, "{new:?}");
            index.remove(old.name, |now| now.is_still(&new));
            assert_eq!(index.files(), 0, "{new:?}");
        }
        // What was seen of the body of one does not count for another.
        for (was, is_checked) in [((1, 10), true), ((1, 20), false)] {
            index.stored(old, &rules(0));
            assert!(index.renewed(was, Known { len: 30, checked: false, ..old }));
            assert_eq!(index.remove_all(1, |_| true).len(), 1);
            index.stored(old, &rules(0));
            index.renewed(was, Known { len: 30, checked: false, ..old });
            assert_eq!(index.find(old.name.place, &rules(0), |_| 0, &mut Vec::new()).unwrap().0.checked, is_checked);
        }
    }

    #[test]
    fn a_url_that_is_asked_for_in_many_ways_has_a_bound() {
        let index = Index::new();
        for scope in 0..1000 {
            index.stored(known(1, scope, 0, 0, 1), &rules(0));
            assert!(find(&index, 1, 0, 0, 0).is_some(), "the one that is asked for stays ({scope})");
        }
        assert_eq!((index.files(), index.bytes()), (MOST_OF_ONE, MOST_OF_ONE as u64));
        assert!(!index.found(known(1, 5000, 0, 0, 1), &rules(0)));
    }

    #[test]
    fn the_least_recently_used_goes_first_over_all_parts() {
        let index = Index::new();
        for resource in 0..64 {
            index.stored(known(resource, 0, 0, 0, 10), &rules(0));
        }
        assert!(index.found(known(100, 0, 0, 0, 10), &rules(0)) && !index.found(known(5, 0, 0, 0, 10), &rules(0)));
        assert!(find(&index, 0, 0, 0, 0).is_some());
        let mut gone = Vec::new();
        assert!(index.reserve(35, 650, &mut gone));
        let order: Vec<u128> = gone.iter().map(|g| g.name.place.resource).collect();
        assert_eq!(order, [100, 1, 2, 3], "what was found on the disk, then by use");
        assert_eq!((index.files(), index.bytes()), (61, 645));
        index.release(35);
        assert!(!index.reserve(651, 650, &mut gone), "more than there is");
        assert_eq!((gone.len(), index.files(), index.bytes()), (4, 61, 610), "and nothing goes for it");
        // What is kept for others is not to be had either, whatever else goes.
        assert!(index.reserve(400, 650, &mut gone) && index.bytes() <= 650);
        let (files, before) = (index.files(), gone.len());
        assert!(!index.reserve(251, 650, &mut gone));
        assert_eq!((index.files(), gone.len()), (files, before));
        assert!(index.reserve(250, 650, &mut gone));
        assert_eq!((index.files(), index.bytes()), (0, 650));
        index.release(650);
        assert_eq!(index.bytes(), 0);
    }

    #[test]
    fn no_place_is_lost_when_files_come_and_go() {
        let index = Index::new();
        for round in 0..50u128 {
            for i in 0..100 {
                index.stored(known(i % 7, u64::try_from(i).unwrap(), 0, 0, 3), &rules(0));
            }
            index.remove_all(round % 7, |_| true);
            index.remove(known(3, 3, 0, 0, 0).name, |now| now.inode == 1);
            index.shrink(90, usize::MAX, &mut Vec::new());
            let listed: usize = (0..7).map(|r| index.shard(r).of(r).count()).sum();
            assert_eq!((listed, index.bytes()), (index.files(), 3 * index.files() as u64));
        }
        assert!(index.shards.iter().all(|s| s.lock().unwrap().slots.len() <= 100));
        assert_eq!(index.drain().len(), 30);
        assert_eq!((index.files(), index.bytes()), (0, 0));
        assert!(index.evict().is_none());
    }

    /// (`MOST_FILES` times this, and as much again for the table, is what the index may take.)
    #[test]
    fn a_file_costs_little_memory() {
        assert!(size_of::<Option<Slot>>() <= 128, "{}", size_of::<Option<Slot>>());
    }
}
