//! A file of the cache, opened for a request: it is an answer to it, whole and of some use, or nothing.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_io::file::{Disk as Wait, File};

use super::Disk;
use super::head::{Head, TELLS_LENGTH};
use super::index::Known;
use super::name::{Name, Place};
use super::volume::Volume;
use super::write::blocks;
use crate::key::Primary;
use crate::policy::{self, RequestInfo};
use crate::shown::{Life, Shown};

/// What is read of a file at first: nearly all heads are shorter.
const FIRST: u64 = 4096;
/// So much is read at once, and by a thread that must not wait: it has others to serve.
const AT_HAND: u64 = 64 * 1024;
/// A file that gets a new head at the moment is looked at again after a while, a few times.
const AGAIN: u32 = 5;
const MOMENT: Duration = Duration::from_millis(3);

/// An answer on the disk, open to be sent. Those who ask for it at the same time share it.
#[derive(Debug)]
pub struct Stored {
    pub(crate) head: Head,
    /// What the head says, as far as the configuration allows it now.
    pub(crate) shown: Arc<Shown>,
    pub(crate) file: Arc<File>,
    /// Where the body begins.
    pub(crate) at: u64,
    /// The body, if it is small enough for the memory.
    pub(crate) body: Option<Vec<u8>>,
    pub(super) name: Name,
    disk: Disk,
}

impl Drop for Stored {
    fn drop(&mut self) {
        self.disk.close(&self.file);
    }
}

/// Which file is to be read, for whom. It may go to another thread.
pub struct Question {
    pub(super) disk: Disk,
    /// The file, as it was known when it was found.
    pub(super) known: Known,
    pub(super) primary: Vec<u8>,
    pub(super) variant: Vec<u8>,
    /// Bodies up to this size are read, too.
    pub(super) small: u64,
    pub(super) now: u64,
}

/// Why a file is no answer.
pub(super) enum Bad {
    /// The next time it may be one.
    Io(io::Error),
    /// It is not what its name says, or not whole.
    Damaged,
    /// It is as it should be, and still not for this request.
    NotFor,
    Past,
}

impl From<io::Error> for Bad {
    fn from(e: io::Error) -> Bad {
        Bad::Io(e)
    }
}

/// Why a file is no answer, and the file itself, if it could be opened.
pub(super) struct Refused {
    pub why: Bad,
    pub file: Option<File>,
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        Refused { why: e.into(), file: None }
    }
}

/// A file with what is known of it.
pub(super) struct Opened {
    pub file: File,
    /// The first bytes of it, with the first head at least.
    bytes: Vec<u8>,
    /// Where the body begins.
    pub at: u64,
    pub first: Head,
    /// The one that counts.
    pub head: Head,
}

/// Opens the file `name` and reads what it says of itself. `seen` is told of the file as soon as it is open.
pub(super) fn open(volume: &dyn Volume, name: &Name, wait: Wait, seen: &mut dyn FnMut(&File)) -> Result<Opened, Refused> {
    let (mut before, mut left) = (None, AGAIN);
    loop {
        let file = volume.read(&name.path(), wait)?;
        seen(&file);
        let modified = file.facts().modified;
        // The file was given its time when it was whole, and when it got another head: whoever has written to it
        // since has changed that.
        let bad = match look(&file, wait) {
            Ok(Looked { bytes, at, first, head }) if modified.nanos == 0 && u64::try_from(modified.secs).ok() == Some(head.kept_until()) => return Ok(Opened { file, bytes, at, first, head }),
            Ok(_) => Bad::Damaged,
            Err(bad) => bad,
        };
        // It may be getting a new head at this moment. Then its time is another one soon.
        let is_final = !matches!(bad, Bad::Damaged) || left == 0 || (before == Some(modified) && modified.nanos == 0);
        if is_final {
            return Err(Refused { why: bad, file: Some(file) });
        }
        if wait == Wait::Never {
            return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
        }
        (before, left) = (Some(modified), left - 1);
        std::thread::sleep(MOMENT);
    }
}

/// What the first look at a file has shown: the fields of [`Opened`].
struct Looked {
    bytes: Vec<u8>,
    at: u64,
    first: Head,
    head: Head,
}

fn look(file: &File, wait: Wait) -> Result<Looked, Bad> {
    let len = file.facts().len;
    // A small file comes whole with the first look.
    let mut bytes = Vec::new();
    fill(file, &mut bytes, if len <= AT_HAND { len } else { FIRST }, wait)?;
    let length = bytes.get(..TELLS_LENGTH).and_then(Head::length).ok_or(Bad::Damaged)?;
    fill(file, &mut bytes, (length as u64).min(len), wait)?;
    let first = Head::decode(&bytes).ok_or(Bad::Damaged)?;
    let at = length as u64;
    let end = at.checked_add(first.len).ok_or(Bad::Damaged)?;
    let head = if len == end {
        first.clone()
    } else if len.checked_sub(end) == Some(first.place()) {
        let mut later = vec![0; usize::try_from(first.place()).map_err(|_| Bad::Damaged)?];
        read_all(file, &mut later, end, wait)?;
        Head::decode(&later).filter(|later| first.is_same(later)).ok_or(Bad::Damaged)?
    } else {
        return Err(Bad::Damaged);
    };
    Ok(Looked { bytes, at, first, head })
}

impl Question {
    /// Reads the file, or only its head if the body is large. `None`: it is no answer. A file that is
    /// damaged or of no use any more is removed. `WouldBlock`: that would have to wait for the disk, and `wait` says
    /// that it must not.
    pub fn read(&self, wait: Wait) -> io::Result<Option<Arc<Stored>>> {
        let shared = self.disk.shared();
        let (name, mut known, mut there) = (self.known.name, self.known, None);
        let read = match self.look(wait, &mut there) {
            // (It may be getting a new head: what was seen of it does not count.)
            Err(Refused { why: Bad::Io(e), .. }) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
            read => read,
        };
        // Another process may have replaced it. (Or this one: then the index knows already.)
        if let Some(there) = there.filter(|there| there.which() != known.which())
            && let Some(now) = shared.index.replaced(known.which(), there)
        {
            known = now;
        }
        let Refused { why, file } = match read {
            Ok(stored) => {
                let stored = Arc::new(stored);
                shared.index.opened(&known, &stored);
                return Ok(Some(stored));
            }
            Err(refused) => refused,
        };
        match why {
            // Another process has removed it, or somebody by hand.
            Bad::Io(e) if e.kind() == io::ErrorKind::NotFound => shared.index.remove(name, |now| now.is_still(&known)),
            Bad::Io(e) => shared.tell(&format!("cannot read a file: {e}")),
            Bad::NotFor => {}
            Bad::Damaged | Bad::Past => file.into_iter().for_each(|file| self.disk.remove_open(name, Arc::new(file))),
        }
        Ok(None)
    }

    fn look(&self, wait: Wait, there: &mut Option<Known>) -> Result<Stored, Refused> {
        let (shared, name) = (self.disk.shared(), self.known.name);
        let Opened { file, bytes, at, head, .. } = open(&*shared.volume, &name, wait, &mut |file| {
            let facts = file.facts();
            let kept_until = u64::try_from(facts.modified.secs).unwrap_or(0);
            *there = Some(Known { name, inode: facts.inode, len: facts.len, takes: file.takes().max(blocks(facts.len)), fresh_until: kept_until, keeps: 0, asked: 0, checked: false });
        })?;
        match self.answer(&file, bytes, at, &head, wait) {
            Ok((shown, body)) => Ok(Stored { head, shown: Arc::new(shown), file: Arc::new(file.that_stays()), at, body, name, disk: self.disk.clone() }),
            Err(why) => Err(Refused { why, file: Some(file) }),
        }
    }

    /// What the file says, and its body if that is small. `bytes`: what was read of it.
    fn answer(&self, file: &File, mut bytes: Vec<u8>, at: u64, head: &Head, wait: Wait) -> Result<(Shown, Option<Vec<u8>>), Bad> {
        let shown = self.check(head)?;
        let mut body = None;
        if head.len <= self.small {
            let end = at + head.len;
            if wait == Wait::Never && end > AT_HAND {
                return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
            }
            fill(file, &mut bytes, end, wait)?;
            let mut read = bytes.split_off(usize::try_from(at).map_err(|_| Bad::Damaged)?);
            read.truncate(usize::try_from(head.len).map_err(|_| Bad::Damaged)?);
            if blake3::hash(&read).as_bytes()[..16] != head.sum {
                return Err(Bad::Damaged);
            }
            body = Some(read);
        }
        Ok((shown, body))
    }

    /// What the file says, as far as it is for this request and the configuration allows it.
    fn check(&self, head: &Head) -> Result<Shown, Bad> {
        if head.primary != self.primary || head.vary != self.known.name.vary || head.variant != self.variant {
            // Two keys may have one name. But a file whose key has another name was put here.
            let own = Primary::read(&head.primary).map(|primary| Name::new(Place::of(&primary), head.vary, &head.variant));
            return Err(if own == Some(self.known.name) { Bad::NotFor } else { Bad::Damaged });
        }
        let rules = &self.disk.shared().limits.rules;
        // (A part is under the key of a part, and only who asks for that finds it.)
        if (head.vary != 0 && !rules.process_vary) || !(rules.valid.takes(head.status) || head.status == 206) {
            return Err(Bad::NotFor);
        }
        // (The configuration may be another one than when it was stored.)
        let life = policy::life_again(rules, &head.headers, head.status, head.life.fresh, head.origin.is_any());
        let shown = head.shown(life);
        if shown.age(self.now) < shown.life.kept { Ok(shown) } else { Err(Bad::Past) }
    }
}

impl Head {
    fn shown(&self, life: Life) -> Shown {
        let (etag, last_modified) = policy::validators(&self.headers);
        Shown {
            status: self.status,
            headers: self.headers.clone(),
            etag,
            last_modified,
            origin: self.origin.clone(),
            life,
            initial_age: self.initial_age,
            response_time: self.response_time,
        }
    }
}

impl Stored {
    /// Whether the body was read with the head. For the tests.
    #[doc(hidden)]
    pub fn has_body(&self) -> bool {
        self.body.is_some()
    }

    pub(super) fn is_for(&self, info: &RequestInfo, now: u64) -> bool {
        self.shown.age(now) < self.shown.life.kept && self.head.primary == info.primary.key && self.head.variant == info.variants.encode(self.head.vary)
    }

    /// Until when it is fresh, and how much longer it is of use, in seconds.
    pub(super) fn until(&self) -> (u64, u32) {
        let Shown { life, initial_age, response_time, .. } = &*self.shown;
        let fresh_until = response_time.saturating_add(life.fresh.saturating_sub(*initial_age));
        (fresh_until, u32::try_from(life.kept - life.fresh).unwrap_or(u32::MAX))
    }
}

/// Reads on until `bytes` has the first `len` of the file. One that ends before that is broken.
fn fill(file: &File, bytes: &mut Vec<u8>, len: u64, wait: Wait) -> Result<(), Bad> {
    let at = bytes.len();
    let len = usize::try_from(len).map_err(|_| Bad::Damaged)?;
    if len <= at {
        return Ok(());
    }
    bytes.resize(len, 0);
    read_all(file, &mut bytes[at..], at as u64, wait)
}

fn read_all(file: &File, mut room: &mut [u8], mut at: u64, wait: Wait) -> Result<(), Bad> {
    while !room.is_empty() {
        match file.read_at(room, at, wait)? {
            0 => return Err(Bad::Damaged),
            n => {
                room = &mut room[n..];
                at += n as u64;
            }
        }
    }
    Ok(())
}
