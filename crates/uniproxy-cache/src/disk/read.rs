//! A file of the cache, opened for a request: it is an answer to it, whole and fresh, or nothing.

use std::io;
use std::sync::Arc;

use uniproxy_io::file::{Disk as Wait, File};

use super::Disk;
use super::head::{Head, TELLS_LENGTH};
use super::index::{Gone, Known};
use super::name::{Name, Place};
use super::write::blocks;
use crate::key::Primary;
use crate::policy::{self, RequestInfo};

/// What is read of a file at first: nearly all heads are shorter.
const FIRST: u64 = 4096;
/// So much is read at once, and by a thread that must not wait: it has others to serve.
const AT_HAND: u64 = 64 * 1024;

/// An answer on the disk, open to be sent. Those who ask for it at the same time share it.
#[derive(Debug)]
pub struct Stored {
    pub(crate) head: Head,
    pub(crate) etag: Option<Vec<u8>>,
    pub(crate) last_modified: Option<u64>,
    pub(crate) file: Arc<File>,
    /// Where the body begins.
    pub(crate) at: u64,
    /// The body, if it is small enough for the memory.
    pub(crate) body: Option<Vec<u8>>,
    fresh_until: u64,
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
enum Bad {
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

impl Question {
    /// Reads the file, or only its head if the body is large. `None`: it is no answer. A file that is
    /// damaged or past is removed. `WouldBlock`: that would have to wait for the disk, and `wait` says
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
                self.disk.remove(vec![Gone { name: self.name, inode: Some(inode) }]);
            }
        }
        Ok(None)
    }

    fn look(&self, wait: Wait, there: &mut Option<Known>) -> Result<Stored, Bad> {
        let shared = self.disk.shared();
        let file = shared.volume.read(&self.name.path(), wait)?;
        let facts = *file.facts();
        let fresh_until = u64::try_from(facts.modified.secs).unwrap_or(0);
        *there = Some(Known { name: self.name, inode: facts.inode, takes: blocks(facts.len), fresh_until, asked: 0, checked: false });
        // A small file comes whole with the first look.
        let first = if facts.len <= AT_HAND { facts.len } else { FIRST };
        let mut bytes = Vec::new();
        fill(&file, &mut bytes, first, wait)?;
        let length = bytes.get(..TELLS_LENGTH).and_then(Head::length).ok_or(Bad::Damaged)?;
        fill(&file, &mut bytes, (length as u64).min(facts.len), wait)?;
        let head = Head::decode(&bytes).ok_or(Bad::Damaged)?;
        let at = length as u64;
        // The file was given its time when it was whole: whoever has written to it since has changed that.
        let is_whole = at.checked_add(head.len) == Some(facts.len);
        let is_untouched = fresh_until == head.fresh_until() && facts.modified.nanos == 0;
        if !is_whole || !is_untouched {
            return Err(Bad::Damaged);
        }
        let fresh_until = self.check(&head)?;
        let mut body = None;
        if head.len <= self.small {
            if wait == Wait::Never && facts.len > AT_HAND {
                return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
            }
            fill(&file, &mut bytes, facts.len, wait)?;
            let read = bytes.split_off(length);
            if blake3::hash(&read).as_bytes()[..16] != head.sum {
                return Err(Bad::Damaged);
            }
            body = Some(read);
        }
        let (etag, last_modified) = policy::validators(&head.headers);
        Ok(Stored { head, etag, last_modified, file: Arc::new(file), at, body, fresh_until, disk: self.disk.clone() })
    }

    /// Until when the answer in the file is one for this request.
    fn check(&self, head: &Head) -> Result<u64, Bad> {
        if head.primary != self.primary || head.vary != self.name.vary || head.variant != self.variant {
            // Two keys may have one name. But a file whose key has another name was put here.
            let own = Primary::read(&head.primary).map(|primary| Name::new(Place::of(&primary), head.vary, &head.variant));
            return Err(if own == Some(self.name) { Bad::NotFor } else { Bad::Damaged });
        }
        let limits = &self.disk.shared().limits;
        if head.vary != 0 && !limits.vary {
            return Err(Bad::NotFor);
        }
        // The configuration may allow less than when it was stored.
        let left = head.lifetime.min(limits.max_age).saturating_sub(head.initial_age);
        let fresh_until = head.response_time.saturating_add(left);
        if self.now < fresh_until { Ok(fresh_until) } else { Err(Bad::Past) }
    }
}

impl Stored {
    /// Whether the body was read with the head. For the tests.
    #[doc(hidden)]
    pub fn has_body(&self) -> bool {
        self.body.is_some()
    }

    pub(super) fn is_for(&self, info: &RequestInfo, now: u64) -> bool {
        now < self.fresh_until && self.head.primary == info.primary.key && self.head.variant == info.variants.encode(self.head.vary)
    }
}

/// Reads on until `bytes` has the first `len` of the file. One that ends before that is broken.
fn fill(file: &File, bytes: &mut Vec<u8>, len: u64, wait: Wait) -> Result<(), Bad> {
    let mut at = bytes.len();
    let len = usize::try_from(len).map_err(|_| Bad::Damaged)?;
    if len <= at {
        return Ok(());
    }
    bytes.resize(len, 0);
    while at < len {
        match file.read_at(&mut bytes[at..], at as u64, wait)? {
            0 => return Err(Bad::Damaged),
            n => at += n,
        }
    }
    Ok(())
}
