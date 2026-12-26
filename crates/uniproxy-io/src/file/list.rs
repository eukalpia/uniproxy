//! What is in a directory.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};

use super::{Links, Moment};
use crate::sys::cvt;

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u8>,
    pub dir: bool,
    pub len: u64,
    pub modified: Moment,
}

/// The entries of a directory.
#[derive(Debug, Default)]
pub struct Listed {
    pub entries: Vec<Entry>,
    /// There are more than were asked for.
    pub more: bool,
}

/// An open directory, closed when this is dropped.
pub(super) struct Reading(*mut libc::DIR);

impl Drop for Reading {
    fn drop(&mut self) {
        // SAFETY: it came from `fdopendir`, and nobody uses it after this.
        unsafe { libc::closedir(self.0) };
    }
}

impl Reading {
    pub(super) fn of(dir: OwnedFd) -> io::Result<Reading> {
        let fd = dir.into_raw_fd();
        // SAFETY: `fd` is open and ours; the stream owns it from here on.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: a call that fails leaves the descriptor to us.
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(Reading(stream))
    }

    pub(super) fn next(&mut self) -> Option<Vec<u8>> {
        // SAFETY: the stream is open, and used by one thread at a time (`&mut`).
        let entry = unsafe { libc::readdir(self.0) };
        if entry.is_null() {
            return None;
        }
        // SAFETY: an entry is valid until the next call; its name ends with a zero byte. The
        // reference is to the name alone: an entry may be shorter than its C type.
        Some(unsafe { CStr::from_ptr((&raw const (*entry).d_name).cast()) }.to_bytes().to_vec())
    }

    fn look(&self, name: &[u8], flags: libc::c_int) -> Option<libc::stat> {
        let path = std::ffi::CString::new(name).ok()?;
        // SAFETY: `stat` is numbers, for which zeroes are valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the stream is open, `path` ends with a zero byte, and `st` is writable.
        cvt(unsafe { libc::fstatat(libc::dirfd(self.0), path.as_ptr(), &raw mut st, flags) }).ok().map(|_| st)
    }

    /// What is under `name`, a link itself and not where it leads. `None`: it has gone.
    pub(super) fn lstat(&self, name: &[u8]) -> Option<libc::stat> {
        self.look(name, libc::AT_SYMLINK_NOFOLLOW)
    }

    /// What `name` is; `None` if it is nothing that is served, or has gone. `open` opens it as a client
    /// would get it.
    fn entry(&self, name: Vec<u8>, open: &dyn Fn(&[u8]) -> io::Result<OwnedFd>, links: Links) -> Option<Entry> {
        let is = |st: &libc::stat, kind| st.st_mode & libc::S_IFMT == kind;
        let mut st = self.lstat(&name)?;
        if is(&st, libc::S_IFLNK) {
            match links {
                Links::Refuse => return None,
                Links::Follow => st = self.look(&name, 0)?,
                // Nobody is to hear of one that leads to where it may not.
                Links::Inside => {
                    let there = open(&name).ok()?;
                    // SAFETY: the descriptor is open, and `st` is writable.
                    cvt(unsafe { libc::fstat(there.as_raw_fd(), &raw mut st) }).ok()?;
                }
            }
        }
        let dir = is(&st, libc::S_IFDIR);
        if !dir && !is(&st, libc::S_IFREG) {
            return None;
        }
        Some(Entry { name, dir, len: u64::try_from(st.st_size).unwrap_or(0), modified: Moment { secs: st.st_mtime, nanos: 0 } })
    }
}

/// Whether nothing is in it.
pub(super) fn is_empty(dir: OwnedFd) -> io::Result<bool> {
    let mut dir = Reading::of(dir)?;
    Ok(std::iter::from_fn(|| dir.next()).all(|name| name == b"." || name == b".."))
}

pub(super) fn list(dir: OwnedFd, open: &dyn Fn(&[u8]) -> io::Result<OwnedFd>, links: Links, most: usize) -> io::Result<Listed> {
    let mut dir = Reading::of(dir)?;
    let mut out = Listed::default();
    while let Some(name) = dir.next() {
        if name == b"." || name == b".." {
            continue;
        }
        if out.entries.len() == most {
            out.more = true;
            break;
        }
        out.entries.extend(dir.entry(name, open, links));
    }
    Ok(out)
}
