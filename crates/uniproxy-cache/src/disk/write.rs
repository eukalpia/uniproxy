//! Writing the files, on a thread of its own: whoever waits for a client or a server never waits for
//! this. What has come of an answer is handed over in pieces; when the disk takes them more slowly
//! than they come, the answer is not stored.
//!
//! A file is written under another name beside its own, which it gets when it is whole. All that
//! removes files is done here, too.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_io::file::File;

use super::head::Head;
use super::index::{Gone, Known, Meant};
use super::name::{self, DirKind, Kind, Name, Place, kind};
use super::read::{self, Bad, Opened, Refused};
use super::volume::Target;
use super::{Disk, MOST_FILES, Shared, lock};
use crate::flight::{Flight, Lead};
use crate::found::SMALL;
use crate::policy;
use crate::shown::Shown;

/// A piece of a body goes to the thread when it is so long.
const PIECE: usize = 128 * 1024;
/// So much of one answer may wait to be written, and so much of all of them. The first is enough for the
/// hiccups of a disk that is fast enough on the whole.
const MOST_WAITING: u64 = 8 * 1024 * 1024;
const MOST_WAITING_IN_ALL: u64 = 64 * 1024 * 1024;
/// Answers that are longer than a piece, each of which is an open file until it is whole.
const MOST_OPEN: usize = 256;
/// How long it is believed how much room there is.
const ROOM_KNOWN: Duration = Duration::from_millis(500);

/// An answer that is being stored, as both sides see it.
pub(super) struct Draft {
    /// Tells the drafts apart.
    pub n: u64,
    pub name: Name,
    /// Without the length and the checksum of the body, which nobody knows yet.
    pub head: Head,
    /// When the server was asked, for `Forgotten`.
    pub asked: u64,
    /// It is not stored any more.
    failed: AtomicBool,
    /// Bytes that are to be written.
    waiting: AtomicU64,
    /// Those who read it while it is being stored.
    flight: Option<Arc<Flight>>,
}

impl Draft {
    fn fails(&self) {
        self.failed.store(true, Relaxed);
        self.flight.iter().for_each(|flight| flight.is_lost());
    }
}

/// A new head for a file that is there.
pub(super) struct Renewal {
    pub name: Name,
    pub shown: Arc<Shown>,
    pub asked: u64,
    /// Until the file says it, the others hear it from this.
    pub lead: Option<Lead>,
}

pub(super) enum Job {
    /// The next bytes of a body.
    Piece(Arc<Draft>, Vec<u8>),
    /// The last ones. Whoever comes until they are there joins those who read it already, as long as there is
    /// the lead.
    Last(Arc<Draft>, Vec<u8>, Option<Lead>),
    Renew(Box<Renewal>),
    /// The answer was cut, or is not to be stored.
    Drop(Arc<Draft>),
    Remove(Vec<Gone>),
    /// All files.
    Clear,
    /// A file that was removed while it was being sent.
    Close(Arc<File>),
    /// Look on the disk for the files of the resources in `Shared::sought`.
    Seek,
}

/// The side of the answer. Dropped without [`finish`](Saving::finish), nothing is stored.
pub(crate) struct Saving {
    disk: Disk,
    draft: Arc<Draft>,
    piece: Vec<u8>,
    done: bool,
}

impl Saving {
    pub(super) fn new(disk: Disk, n: u64, name: Name, head: Head, asked: u64, flight: Option<Arc<Flight>>) -> Saving {
        let draft = Draft { n, name, head, asked, failed: AtomicBool::new(false), waiting: AtomicU64::new(0), flight };
        Saving { disk, draft: Arc::new(draft), piece: Vec::new(), done: false }
    }

    /// Takes the next bytes. False: it is not stored.
    pub fn body(&mut self, chunk: &[u8]) -> bool {
        if self.done || self.draft.failed.load(Relaxed) {
            return false;
        }
        let is_full = |piece: &Vec<u8>, more: usize| !piece.is_empty() && piece.len() + more > PIECE;
        if is_full(&self.piece, chunk.len()) && !self.hand_over_piece() {
            return false;
        }
        self.piece.extend_from_slice(chunk);
        !is_full(&self.piece, 0) || self.hand_over_piece()
    }

    fn hand_over_piece(&mut self) -> bool {
        let handed = self.hand_over(Job::Piece);
        if handed {
            // It is a long one: the next piece will be as large.
            self.piece = Vec::with_capacity(PIECE);
        }
        handed
    }

    pub fn max_object(&self) -> u64 {
        self.disk.max_object()
    }

    /// The answer is whole. False: it is not stored, for one of the reasons above, or because it is
    /// of no use any more. `lead`: see [`Job::Last`].
    pub fn finish(mut self, now: u64, lead: Option<Lead>) -> bool {
        let Head { response_time, initial_age, life, .. } = &self.draft.head;
        let is_of_use = policy::current_age(*initial_age, *response_time, now) < life.kept;
        let is_good = is_of_use && !self.draft.failed.load(Relaxed);
        let handed = is_good && self.hand_over(|draft, piece| Job::Last(draft, piece, lead));
        self.done |= handed;
        handed
    }

    fn hand_over(&mut self, job: impl FnOnce(Arc<Draft>, Vec<u8>) -> Job) -> bool {
        let (shared, n) = (self.disk.shared(), self.piece.len() as u64);
        let one = self.draft.waiting.fetch_add(n, Relaxed) + n;
        let all = shared.waiting.fetch_add(n, Relaxed) + n;
        if one <= MOST_WAITING && all <= MOST_WAITING_IN_ALL && self.disk.send(job(self.draft.clone(), std::mem::take(&mut self.piece))) {
            return true;
        }
        self.draft.waiting.fetch_sub(n, Relaxed);
        shared.waiting.fetch_sub(n, Relaxed);
        shared.counts.given_up.fetch_add(1, Relaxed);
        self.leave();
        false
    }

    /// Nothing more comes, and nothing is stored.
    fn leave(&mut self) {
        if !std::mem::replace(&mut self.done, true) {
            self.piece = Vec::new();
            self.draft.fails();
            if !self.disk.send(Job::Drop(self.draft.clone())) {
                self.disk.shared().written(self.draft.name);
            }
        }
    }
}

impl Drop for Saving {
    fn drop(&mut self) {
        self.leave();
    }
}

/// Why something is not stored.
enum Why {
    Io(io::Error),
    /// Less than `min_free` is free.
    NoRoom,
    /// All of the size of the cache, or all open files, go to answers that are being written.
    Full,
    /// Not the fault of the disk: the resource has changed, or the process is about to end.
    NotWanted,
}

impl From<io::Error> for Why {
    fn from(e: io::Error) -> Why {
        Why::Io(e)
    }
}

/// A file that is not whole yet.
struct Unfinished {
    file: Box<dyn Target>,
    name: String,
    /// Bytes of the body.
    len: u64,
    sum: blake3::Hasher,
    /// What is kept of the size of the cache for it.
    reserved: u64,
    has_head: bool,
}

fn head_of(draft: &Draft, unfinished: &Unfinished) -> Result<Vec<u8>, Why> {
    let mut sum = [0; 16];
    sum.copy_from_slice(&unfinished.sum.finalize().as_bytes()[..16]);
    let head = Head { len: unfinished.len, sum, ..draft.head.clone() };
    head.encode().ok_or_else(|| Why::Io(io::Error::other("the head is too long")))
}

/// The thread that writes.
pub(super) struct Writer {
    shared: Arc<Shared>,
    open: HashMap<u64, Unfinished>,
    /// What was free, and when.
    room: Option<(Instant, u64)>,
}

impl Writer {
    pub fn new(shared: Arc<Shared>) -> Writer {
        Writer { shared, open: HashMap::new(), room: None }
    }

    /// Works until nobody can ask for anything any more.
    pub fn run(mut self, jobs: Receiver<Job>) {
        for job in jobs {
            match job {
                Job::Piece(draft, bytes) => self.take(&draft, &bytes, false),
                Job::Last(draft, bytes, lead) => {
                    self.take(&draft, &bytes, true);
                    self.shared.written(draft.name);
                    drop(lead);
                }
                Job::Renew(renewal) => {
                    if let Err(why) = self.renew(&renewal) {
                        self.shared.gave_up(&why);
                    }
                    drop(renewal.lead);
                }
                Job::Drop(draft) => {
                    self.shared.written(draft.name);
                    self.discard(draft.n);
                }
                Job::Remove(gone) => self.shared.unlink(&gone),
                Job::Clear => self.shared.clear(),
                Job::Close(file) => drop(file),
                Job::Seek => self.seek(),
            }
        }
        for n in self.open.keys().copied().collect::<Vec<_>>() {
            self.discard(n);
        }
    }

    fn take(&mut self, draft: &Draft, bytes: &[u8], is_last: bool) {
        if !draft.failed.load(Relaxed) {
            let taken = self.write(draft, bytes, is_last).and_then(|()| if is_last { self.finish(draft) } else { Ok(()) });
            if let Err(why) = taken {
                draft.fails();
                self.discard(draft.n);
                self.shared.gave_up(&why);
            }
        }
        draft.waiting.fetch_sub(bytes.len() as u64, Relaxed);
        self.shared.waiting.fetch_sub(bytes.len() as u64, Relaxed);
    }

    fn write(&mut self, draft: &Draft, bytes: &[u8], is_last: bool) -> Result<(), Why> {
        self.see_that_it_is_wanted(draft)?;
        self.see_room(bytes.len() as u64)?;
        let head = draft.head.size() as u64;
        let mut unfinished = match self.open.remove(&draft.n) {
            Some(unfinished) => unfinished,
            None if !is_last && self.open.len() >= MOST_OPEN => return Err(Why::Full),
            None => {
                let name = draft.name.temporary(self.shared.process, draft.n);
                let file = self.shared.volume.create(&name)?;
                Unfinished { file, name, len: 0, sum: blake3::Hasher::new(), reserved: 0, has_head: false }
            }
        };
        let wanted = blocks(head + unfinished.len + bytes.len() as u64);
        let more = wanted.saturating_sub(unfinished.reserved);
        let mut gone = Vec::new();
        let has_room = self.shared.index.reserve(more, self.shared.limits.size, &mut gone);
        self.shared.evicted(&gone);
        let written = if has_room {
            unfinished.reserved += more;
            unfinished.sum.update(bytes);
            let at = head + unfinished.len;
            unfinished.len += bytes.len() as u64;
            // A small answer is written at once, with its head.
            unfinished.has_head = is_last && at == head;
            match unfinished.has_head {
                true => head_of(draft, &unfinished).and_then(|head| Ok(unfinished.file.write(&[&head, bytes].concat(), 0)?)),
                false => unfinished.file.write(bytes, at).map_err(Why::from),
            }
        } else {
            Err(Why::Full)
        };
        if let (Ok(()), Some(flight)) = (&written, &draft.flight) {
            let open = || Some((Arc::new(self.shared.volume.read(&unfinished.name, uniproxy_io::file::Disk::Wait).ok()?.that_stays()), head));
            flight.written(unfinished.len, open);
        }
        self.open.insert(draft.n, unfinished);
        written
    }

    /// The server has said that the answer in the file is still good.
    fn renew(&self, renewal: &Renewal) -> Result<(), Why> {
        let Renewal { name, shown, asked, .. } = renewal;
        let shared = &self.shared;
        if (shared.host.stopping)() || shared.has_changed(name.place.resource, *asked) {
            return Err(Why::NotWanted);
        }
        let opened = read::open(&*shared.volume, name, uniproxy_io::file::Disk::Wait, &mut |_| {});
        let Opened { file, at, first, head, .. } = match opened {
            Ok(opened) => opened,
            Err(Refused { why: Bad::Io(e), .. }) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            // Whoever asks for it sees that as well, and removes it.
            Err(_) => return Err(Why::NotWanted),
        };
        // Another answer may have its name by now.
        if head.origin != shown.origin || head.response_time > shown.response_time {
            return Err(Why::NotWanted);
        }
        let next = head.saying(shown);
        let bytes = next.encode().filter(|bytes| bytes.len() as u64 <= first.place());
        let mut target = shared.volume.change(&name.path())?;
        let Some(bytes) = bytes.filter(|_| target.stat().is_ok_and(|now| now.inode == file.facts().inode)) else { return Err(Why::NotWanted) };
        // (All of the place, so that nothing is left of the one before.)
        target.write(&[bytes, vec![0; first.place() as usize]].concat()[..first.place() as usize], at + first.len)?;
        let stat = target.finish(time(&next)?)?;
        let fresh_until = next.response_time.saturating_add(next.life.fresh.saturating_sub(next.initial_age));
        let known = Known { name: *name, inode: stat.inode, len: stat.len, takes: stat.takes.max(blocks(stat.len)), fresh_until, keeps: keeps(&next), asked: *asked, checked: false };
        let facts = file.facts();
        if !shared.index.renewed((facts.inode, facts.len), known) {
            // It had to go meanwhile, and whoever was told so has looked for the one with the old head.
            shared.unlink(&[Gone { name: *name, meant: Meant::Open(Arc::new(file)) }]);
        }
        if shared.has_changed(name.place.resource, *asked) {
            shared.unlink(&shared.index.remove_all(name.place.resource, |asked| shared.has_changed(name.place.resource, asked)));
        }
        Ok(())
    }

    /// The body is written: the head and the name make an answer of it.
    fn finish(&mut self, draft: &Draft) -> Result<(), Why> {
        let shared = self.shared.clone();
        let Some(mut unfinished) = self.open.remove(&draft.n) else { return Err(Why::NotWanted) };
        let name = std::mem::take(&mut unfinished.name);
        let has_head = match unfinished.has_head {
            true => Ok(()),
            false => head_of(draft, &unfinished).and_then(|head| Ok(unfinished.file.write(&head, 0)?)),
        };
        let finished = has_head.and_then(|()| {
            // After a loss of power there may be holes in what the system had not written yet. Nobody compares
            // a long body with its checksum: it gets its name when the disk has it.
            if unfinished.len > SMALL {
                unfinished.file.flush()?;
            }
            let stat = unfinished.file.finish(time(&draft.head)?)?;
            self.see_that_it_is_wanted(draft)?;
            let naming = lock(&shared.naming);
            shared.volume.rename(&name, &draft.name.path())?;
            Ok((stat, naming))
        });
        // (From here on the file counts with what it takes.)
        shared.index.release(unfinished.reserved);
        let (stat, naming) = match finished {
            Ok(finished) => finished,
            Err(why) => {
                let _ = shared.volume.remove(&name);
                return Err(why);
            }
        };
        let known = Known {
            name: draft.name,
            inode: stat.inode,
            len: stat.len,
            takes: stat.takes.max(blocks(stat.len)),
            fresh_until: draft.head.response_time.saturating_add(draft.head.life.fresh.saturating_sub(draft.head.initial_age)),
            keeps: keeps(&draft.head),
            asked: draft.asked,
            checked: true,
        };
        let mut gone = shared.index.stored(known, &shared.rules((shared.host.now)()));
        drop(naming);
        shared.counts.stored.fetch_add(1, Relaxed);
        let before = gone.len();
        shared.index.shrink(shared.limits.size, MOST_FILES, &mut gone);
        shared.counts.evicted.fetch_add((gone.len() - before) as u64, Relaxed);
        // Who has changed the resource a moment ago has not found this file, if it was not there yet.
        gone.extend(shared.index.remove_all(draft.name.place.resource, |asked| shared.has_changed(draft.name.place.resource, asked)));
        shared.unlink(&gone);
        Ok(())
    }

    fn see_that_it_is_wanted(&self, draft: &Draft) -> Result<(), Why> {
        let is_past = (self.shared.host.stopping)() || self.shared.has_changed(draft.name.place.resource, draft.asked);
        if is_past { Err(Why::NotWanted) } else { Ok(()) }
    }

    /// Whether `min_free` stays free when `n` bytes more are written.
    fn see_room(&mut self, n: u64) -> Result<(), Why> {
        let least = self.shared.limits.min_free;
        let known = self.room.filter(|(at, left)| at.elapsed() < ROOM_KNOWN && *left >= least.saturating_add(n));
        let (at, left) = match known {
            Some(known) => known,
            None => (Instant::now(), self.shared.volume.free()?),
        };
        if left < least.saturating_add(n) {
            return Err(Why::NoRoom);
        }
        self.room = Some((at, left - n));
        Ok(())
    }

    fn discard(&mut self, n: u64) {
        if let Some(unfinished) = self.open.remove(&n) {
            self.shared.index.release(unfinished.reserved);
            let _ = self.shared.volume.remove(&unfinished.name);
        }
    }

    /// Removes files that the index may not know: of a process before this one, or beside it.
    fn seek(&self) {
        for resource in self.shared.take_sought() {
            let place = Place { resource, scope: 0 };
            let (dir, beginning) = (place.dir(), place.beginning());
            let mut found = Vec::new();
            let _ = self.shared.volume.each(&dir, &mut |file, stat| {
                if file.starts_with(beginning.as_bytes())
                    && let Kind::Stored(name) = kind(file)
                    && !self.shared.index.has(name)
                {
                    found.push(Gone { name, meant: Meant::Listed(*stat) });
                }
                found.len() < 4096
            });
            self.shared.unlink(&found);
        }
    }
}

/// The time that a file with this head has: the end of its use.
fn time(head: &Head) -> Result<SystemTime, Why> {
    UNIX_EPOCH.checked_add(Duration::from_secs(head.kept_until())).ok_or(Why::NotWanted)
}

fn keeps(head: &Head) -> u32 {
    u32::try_from(head.life.kept - head.life.fresh).unwrap_or(u32::MAX)
}

/// What a file of `len` bytes takes, before the file system has said it.
pub(super) fn blocks(len: u64) -> u64 {
    const BLOCK: u64 = 4096;
    len.div_ceil(BLOCK).saturating_mul(BLOCK)
}

impl Shared {
    fn gave_up(&self, why: &Why) {
        match why {
            Why::NotWanted => return,
            Why::Io(e) => self.tell(&format!("an answer is not stored: {e}")),
            Why::NoRoom => self.tell("answers are not stored: less than min_free is free on the disk"),
            Why::Full => {}
        }
        self.counts.given_up.fetch_add(1, Relaxed);
    }

    /// Removes files. One that has taken the name of the one that was meant stays.
    pub(super) fn unlink(&self, gone: &[Gone]) {
        for one in gone {
            let _naming = lock(&self.naming);
            // (The index has forgotten what was meant: if it knows one of this name, that has come since.)
            if self.index.has(one.name) {
                continue;
            }
            let path = one.name.path();
            if self.volume.stat(&path).is_ok_and(|now| one.meant.is(&now)) {
                let _ = self.volume.remove(&path);
            }
        }
    }

    /// Gives up all directories at once, and removes what is in them beside.
    fn clear(self: &Arc<Shared>) {
        self.clearing.store(false, Relaxed);
        let mut emptied = Vec::new();
        for (dir, _) in self.dirs("").into_iter().filter(|(_, kind)| *kind == DirKind::Ours) {
            let name = name::emptied(&dir, self.process, self.drafts.fetch_add(1, Relaxed));
            match self.volume.rename(&dir, &name) {
                Ok(()) => emptied.push(name),
                Err(e) => self.tell(&format!("cannot remove a directory: {e}")),
            }
        }
        self.index.drain();
        let shared = self.clone();
        let empty = move || emptied.iter().for_each(|dir| shared.empty(dir, &|| true));
        // (Without a thread for it, the next start does it.)
        let _ = std::thread::Builder::new().name("uniproxy-cache-clear".into()).spawn(empty);
    }

    /// These had to make room.
    pub(super) fn evicted(&self, gone: &[Gone]) {
        self.counts.evicted.fetch_add(gone.len() as u64, Relaxed);
        self.unlink(gone);
    }
}
