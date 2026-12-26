//! Files below a directory: opened so that no name leads out of it, read without waiting for the
//! disk, and sent to a socket without being copied through this process.
//!
//! A thread that serves thousands of connections must not wait for a disk. Calls take a [`Disk`]:
//! with [`Disk::Never`] they fail with `WouldBlock` when the kernel does not have the answer in
//! memory, and the caller has a helper thread make the same call with [`Disk::Wait`].

mod list;
mod open;
mod own;
pub(crate) mod safe;
mod send;
pub(crate) mod socket;

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

use crate::sys::uninterrupted_io;

pub use list::{Entry, Listed};
pub use own::{Kind, OwnDir, Stat};
pub use safe::{
    check_dir_writable, create_dir_all_no_follow, make_dir_for, open_append_no_follow, open_regular_read,
    remove_if_it_holds, remove_subdir_files_no_follow, replace_symlink_no_follow, write_atomic_and_hold,
    write_atomic_no_follow,
};

/// Whether a call may wait for the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disk {
    Wait,
    /// `WouldBlock` instead. A system that cannot tell says so every time.
    Never,
}

/// What symbolic links below a directory may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Links {
    /// They are followed as long as they do not lead out of the directory, not even for a moment
    /// on the way. An absolute link counts as one that does.
    Inside,
    /// They are not followed.
    Refuse,
    /// They are followed wherever they lead.
    Follow,
}

/// A directory below which files are opened. It stays the same one when its name is given to
/// another.
#[derive(Debug)]
pub struct Dir(OwnedFd);

/// What a name turned out to be.
#[derive(Debug)]
pub enum Opened {
    File(File),
    Dir,
    /// A device, a pipe or a socket: nothing that is served.
    Other,
}

/// A regular file, open for reading.
#[derive(Debug)]
pub struct File {
    file: std::fs::File,
    facts: Facts,
    takes: u64,
    /// See [`File::that_stays`].
    stays: bool,
}

/// What was known of a file when it was opened. Two that are equal have the same content, as far as
/// a file system can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub len: u64,
    pub modified: Moment,
    /// Of anything about the file, its owner and its name included.
    pub changed: Moment,
    pub device: u64,
    pub inode: u64,
}

/// Seconds since 1970, which may be negative, and nanoseconds after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    pub secs: i64,
    pub nanos: u32,
}

impl Dir {
    /// Opens the directory at `path`, which may be a symbolic link.
    pub fn at(path: &Path, disk: Disk) -> io::Result<Dir> {
        open::root(path, disk).map(Dir)
    }

    /// Opens what `name` names: parts separated by single slashes, without `.` and `..`, or
    /// nothing at all for the directory itself.
    ///
    /// With [`Links::Inside`] a link leads only to what it `may`: that is asked with the name below
    /// this directory that has no link in it.
    ///
    /// `EXDEV` tells of a link that leads out or to where it may not, `ELOOP` of one that is not
    /// followed: see [`is_refused_link`].
    pub fn open(&self, name: &[u8], links: Links, may: &dyn Fn(&[u8]) -> bool, disk: Disk) -> io::Result<Opened> {
        let file = std::fs::File::from(open::beneath(self.0.as_fd(), name, links, may, disk)?);
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Ok(Opened::Dir);
        }
        if !meta.is_file() {
            return Ok(Opened::Other);
        }
        let (facts, takes) = (Facts::of(&meta), meta.blocks().saturating_mul(512));
        Ok(Opened::File(File { file, facts, takes, stays: false }))
    }

    /// The entries of the directory `name`, at most `most` of them, in no order. Links are among them
    /// if [`open`](Self::open) follows them. This waits for the disk.
    pub fn list(&self, name: &[u8], links: Links, may: &dyn Fn(&[u8]) -> bool, most: usize) -> io::Result<Listed> {
        let open = |entry: &[u8]| {
            let path = if name.is_empty() { entry.to_vec() } else { [name, b"/", entry].concat() };
            open::beneath(self.0.as_fd(), &path, links, may, Disk::Wait)
        };
        list::list(open::beneath(self.0.as_fd(), name, links, may, Disk::Wait)?, &open, links, most)
    }
}

/// The bytes of the regular file at `path`, `most` at most: a pipe that nobody writes to does not hold up
/// the thread, a device without an end does not fill the memory, and symbolic links are followed.
pub fn read_whole(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    safe::read_whole_safe(path, most)
}

/// Whether `e` is of [`Dir::open`] and says that there is nothing under this name. A link that is
/// not followed is nothing.
pub fn is_absent(e: &io::Error) -> bool {
    let nothing = matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG));
    nothing || e.kind() == io::ErrorKind::InvalidInput || is_refused_link(e)
}

/// Whether `e` is of [`Dir::open`] and tells of a symbolic link that may not be followed.
pub fn is_refused_link(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EXDEV | libc::ELOOP))
}

impl Facts {
    fn of(meta: &std::fs::Metadata) -> Facts {
        let moment = |secs, nanos: i64| Moment { secs, nanos: u32::try_from(nanos).unwrap_or(0) };
        Facts {
            len: meta.len(),
            modified: moment(meta.mtime(), meta.mtime_nsec()),
            changed: moment(meta.ctime(), meta.ctime_nsec()),
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
}

impl File {
    /// Of the moment when it was opened.
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// The bytes that it took on the disk then. (That is no fact of its content: the disk may settle it later.)
    pub fn takes(&self) -> u64 {
        self.takes
    }

    /// Whether the file is still what it was when it was opened. (Nobody waits for this: the
    /// kernel keeps what it knows of an open file.)
    pub fn is_unchanged(&self) -> io::Result<bool> {
        Ok(Facts::of(&self.file.metadata()?) == self.facts)
    }

    /// Whether no name leads to it any more. Then whoever closes it last waits until the disk has freed
    /// what it took.
    pub fn is_removed(&self) -> bool {
        self.file.metadata().is_ok_and(|now| now.nlink() == 0)
    }

    /// Reads from the position `at` on into `room`. It may be less than there is room for; 0 is the
    /// end of the file.
    pub fn read_at(&self, room: &mut [u8], at: u64, disk: Disk) -> io::Result<usize> {
        match disk {
            Disk::Wait => uninterrupted_io(|| self.file.read_at(room, at)),
            Disk::Never => send::read_in_memory(self.file.as_fd(), room, at),
        }
    }

    /// Whether the kernel has the `len` bytes from `at` on in memory, as far as some of them tell: it
    /// reads ahead, and forgets, in larger pieces than there are between these.
    pub fn is_in_memory(&self, at: u64, len: u64) -> bool {
        const APART: usize = 128 * 1024;
        if len == 0 {
            return true;
        }
        let Some(last) = at.checked_add(len - 1) else {
            return false;
        };
        let there = |pos| send::read_in_memory(self.file.as_fd(), &mut [0], pos).is_ok();
        there(last) && (0..len - 1).step_by(APART).all(|n| at.checked_add(n).is_some_and(there))
    }

    /// The caller sees to it that the bytes which are read of it stay what they are, whatever its length and its time
    /// tell: those behind them may change.
    pub fn that_stays(self) -> File {
        File { stays: true, ..self }
    }

    /// Whether the file has the bytes that it had when it was opened, as far as its length and its
    /// time tell. (Another file may have taken its name: that changes nothing here.)
    pub fn has_same_bytes(&self) -> bool {
        self.stays || self.file.metadata().is_ok_and(|now| {
            let now = Facts::of(&now);
            (now.len, now.modified) == (self.facts.len, self.facts.modified)
        })
    }

    /// Brings the `len` bytes from `at` on into the memory of the kernel.
    pub fn fetch(&self, mut at: u64, len: u64) -> io::Result<()> {
        let end = at.saturating_add(len);
        let mut scratch = vec![0; 64 * 1024];
        while at < end {
            let most = usize::try_from(end - at).unwrap_or(usize::MAX).min(scratch.len());
            match uninterrupted_io(|| self.file.read_at(&mut scratch[..most], at))? {
                0 => break,
                n => at += n as u64,
            }
        }
        Ok(())
    }

    /// Sends `head` to the socket `to` and after it at most `most` bytes from `at` on, these inside
    /// the kernel, and says how much of all that went. Less if the socket has no more room,
    /// `WouldBlock` if it has none; 0 at the end of the file. `Unsupported` if the file system or the
    /// system cannot do that: nothing was sent then.
    ///
    /// The process must ignore `SIGPIPE`, as every Rust program does.
    pub fn send_to(&self, to: BorrowedFd<'_>, head: &[u8], at: u64, most: usize) -> io::Result<usize> {
        if most == 0 {
            return if head.is_empty() { Ok(0) } else { crate::send::send_now(to.as_raw_fd(), head) };
        }
        let gone = if head.is_empty() { 0 } else { crate::send::send_before_more(to.as_raw_fd(), head)? };
        if gone < head.len() {
            return Ok(gone);
        }
        match send::send_file(self.file.as_fd(), to, at, most) {
            // What is wrong will be told to who asks for the rest.
            Err(_) if gone > 0 => Ok(gone),
            sent => sent.map(|n| gone + n),
        }
    }
}
