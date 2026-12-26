//! A file of the cache, opened for a request: it is an answer to it, whole and of some use, or nothing.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_io::file::{Disk as Wait, File};

use super::Disk;
use super::head::{Head, TELLS_LENGTH};
use super::index::{Gone, Known};
use super::name::{Name, Place};
use super::volume::Volume;
use super::write::blocks;
use crate::config::CacheConfig;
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
    pub(super) name: Name,
    /// The file that is known under this name.
    pub(super) inode: u64,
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
pub(super) fn open(volume: &dyn Volume, name: &Name, wait: Wait, seen: &mut dyn FnMut(&File)) -> Result<Opened, Bad> {
    let (mut before, mut left) = (None, AGAIN);
    loop {
        let file = volume.read(&name.path(), wait)?;
        seen(&file);
        let modified = file.facts().modified;
        // The file was given its time when it was whole, and when it got another head: whoever has written to it
        // since has changed that.
        let bad = match look(file, wait) {
            Ok(opened) if modified.nanos == 0 && u64::try_from(modified.secs).ok() == Some(opened.head.kept_until()) => return Ok(opened),
            Ok(_) => Bad::Damaged,
            Err(bad) => bad,
        };
        // It may be getting a new head at this moment. Then its time is another one soon.
        let is_final = !matches!(bad, Bad::Damaged) || left == 0 || (before == Some(modified) && modified.nanos == 0);
        if is_final {
            return Err(bad);
        }
        if wait == Wait::Never {
            return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
        }
        (before, left) = (Some(modified), left - 1);
        std::thread::sleep(MOMENT);
    }
}

fn look(file: File, wait: Wait) -> Result<Opened, Bad> {
    let len = file.facts().len;
    // A small file comes whole with the first look.
    let mut bytes = Vec::new();
    fill(&file, &mut bytes, if len <= AT_HAND { len } else { FIRST }, wait)?;
    let length = bytes.get(..TELLS_LENGTH).and_then(Head::length).ok_or(Bad::Damaged)?;
    fill(&file, &mut bytes, (length as u64).min(len), wait)?;
    let first = Head::decode(&bytes).ok_or(Bad::Damaged)?;
    let at = length as u64;
    let end = at.checked_add(first.len).ok_or(Bad::Damaged)?;
    let head = if len == end {
        first.clone()
    } else if len.checked_sub(end) == Some(first.place()) {
        let mut later = vec![0; usize::try_from(first.place()).map_err(|_| Bad::Damaged)?];
        read_all(&file, &mut later, end, wait)?;
        Head::decode(&later).filter(|later| first.is_same(later)).ok_or(Bad::Damaged)?
    } else {
        return Err(Bad::Damaged);
    };
    Ok(Opened { file, bytes, at, first, head })
}

impl Question {
    /// Reads the file, or only its head if the body is large. `None`: it is no answer. A file that is
    /// damaged or of no use any more is removed. `WouldBlock`: that would have to wait for the disk, and `wait` says
    /// that it must not.
    pub fn read(&self, wait: Wait) -> io::Result<Option<Arc<Stored>>> {
        let shared = self.disk.shared();
        let mut there = None;
        let read = self.look(wait, &mut there);
        // Another process may have replaced it.
        if let Some(there) = there {
            shared.index.seen(there);
        }
        let inode = there.map_or(self.inode, |there| there.inode);
        match read {
            Ok(stored) => {
                let stored = Arc::new(stored);
                shared.index.opened(self.name, &stored);
                return Ok(Some(stored));
            }
            Err(Bad::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
            // Another process has removed it, or somebody by hand.
            Err(Bad::Io(e)) if e.kind() == io::ErrorKind::NotFound => shared.index.remove(self.name, inode),
            Err(Bad::Io(e)) => shared.tell(&format!("cannot read a file: {e}")),
            Err(Bad::NotFor) => {}
            Err(Bad::Damaged | Bad::Past) => {
                shared.index.remove(self.name, inode);
                self.disk.remove_all(vec![Gone { name: self.name, inode: Some(inode) }]);
            }
        }
        Ok(None)
    }

    fn look(&self, wait: Wait, there: &mut Option<Known>) -> Result<Stored, Bad> {
        let shared = self.disk.shared();
        let Opened { file, mut bytes, at, head, .. } = open(&*shared.volume, &self.name, wait, &mut |file| {
            let facts = file.facts();
            let kept_until = u64::try_from(facts.modified.secs).unwrap_or(0);
            *there = Some(Known { name: self.name, inode: facts.inode, takes: blocks(facts.len), fresh_until: kept_until, keeps: 0, asked: 0, checked: false });
        })?;
        let shown = self.check(&head)?;
        let mut body = None;
        if head.len <= self.small {
            let end = at + head.len;
            if wait == Wait::Never && end > AT_HAND {
                return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
            }
            fill(&file, &mut bytes, end, wait)?;
            let mut read = bytes.split_off(usize::try_from(at).map_err(|_| Bad::Damaged)?);
            read.truncate(usize::try_from(head.len).map_err(|_| Bad::Damaged)?);
            if blake3::hash(&read).as_bytes()[..16] != head.sum {
                return Err(Bad::Damaged);
            }
            body = Some(read);
        }
        Ok(Stored { head, shown: Arc::new(shown), file: Arc::new(file.that_stays()), at, body, name: self.name, disk: self.disk.clone() })
    }

    /// What the file says, as far as it is for this request and the configuration allows it.
    fn check(&self, head: &Head) -> Result<Shown, Bad> {
        if head.primary != self.primary || head.vary != self.name.vary || head.variant != self.variant {
            // Two keys may have one name. But a file whose key has another name was put here.
            let own = Primary::read(&head.primary).map(|primary| Name::new(Place::of(&primary), head.vary, &head.variant));
            return Err(if own == Some(self.name) { Bad::NotFor } else { Bad::Damaged });
        }
        let rules = &self.disk.shared().limits.rules;
        // (A part is under the key of a part, and only who asks for that finds it.)
        if (head.vary != 0 && !rules.process_vary) || !(rules.valid.takes(head.status) || head.status == 206) {
            return Err(Bad::NotFor);
        }
        let shown = head.shown(allowed(rules, head.life));
        if shown.age(self.now) < shown.life.kept { Ok(shown) } else { Err(Bad::Past) }
    }
}

/// What the configuration allows of `told`: it may be less than when the answer was stored.
fn allowed(rules: &CacheConfig, told: Life) -> Life {
    let fresh = told.fresh.min(rules.max_age);
    let window = |until: u64, own: u64| match rules.stale.on {
        true => fresh.saturating_add((until - told.fresh).min(rules.stale.most.max(own))),
        false => fresh,
    };
    let (updating, error) = (window(told.updating, rules.stale.while_revalidate), window(told.error, rules.stale.if_error));
    let kept = fresh.saturating_add((told.kept - told.fresh).min(rules.keep));
    Life { fresh, updating, error, kept: kept.max(updating).max(error) }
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
