//! A directory for files of this process alone (the cache on the disk). Nobody else may write there,
//! and it is held open, so that whatever becomes of its name, the files stay in this one.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::list::Reading;
use super::safe::{create_dir_all_no_follow, lstat_at, mkdir_at, open_parent, openat, openat_create, rename_at, trusted_link_owner, unlink_at, unlink_dir_at};
use super::{Dir, Disk, File, Links, Moment, Opened};
use crate::sys::cvt;

/// To list it and to ask how much room there is, a directory has to be open for reading.
const LISTED: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// The right to write that belongs to others than the owner.
const OTHERS_WRITE: u32 = 0o022;

#[derive(Debug)]
pub struct OwnDir(Dir);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// A link, a device, a pipe or a socket.
    Other,
}

/// What the system says of a file in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub kind: Kind,
    pub len: u64,
    /// The bytes of the disk that it occupies.
    pub takes: u64,
    pub inode: u64,
    pub modified: Moment,
}

impl Stat {
    pub fn of(file: &std::fs::File) -> io::Result<Stat> {
        let meta = file.metadata()?;
        let kind = if meta.is_file() { Kind::File } else { Kind::Other };
        let modified = Moment { secs: meta.mtime(), nanos: u32::try_from(meta.mtime_nsec()).unwrap_or(0) };
        Ok(Stat { kind, len: meta.len(), takes: meta.blocks().saturating_mul(512), inode: meta.ino(), modified })
    }

    // (The types of these numbers differ from system to system.)
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn from(st: &libc::stat) -> Stat {
        Stat {
            kind: match st.st_mode & libc::S_IFMT {
                libc::S_IFREG => Kind::File,
                libc::S_IFDIR => Kind::Dir,
                _ => Kind::Other,
            },
            len: u64::try_from(st.st_size).unwrap_or(0),
            takes: u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512),
            inode: st.st_ino as u64,
            modified: Moment { secs: st.st_mtime as i64, nanos: u32::try_from(st.st_mtime_nsec).unwrap_or(0) },
        }
    }
}

fn refused(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.into())
}

/// The path without the slashes at its end: they would lead through a link.
fn plain(path: &Path) -> PathBuf {
    path.components().collect()
}

/// Whether a directory with this owner and these rights is good for the files of `uid`.
fn check(st: &libc::stat, uid: u32) -> io::Result<()> {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFDIR => {}
        libc::S_IFLNK => return Err(refused("it is a symbolic link; name the directory itself")),
        _ => return Err(refused("it is no directory")),
    }
    if st.st_uid != uid {
        return Err(refused(format!("it belongs to the user {}, and the proxy runs as the user {uid}", st.st_uid)));
    }
    // (The width of a mode differs from system to system.)
    #[allow(clippy::unnecessary_cast)]
    let mode = st.st_mode as u32;
    if mode & OTHERS_WRITE != 0 {
        return Err(refused(format!("others may write to it (its mode is {:o}); chmod 700 it", mode & 0o777)));
    }
    Ok(())
}

impl OwnDir {
    /// Sees to it that there is a directory at `path` which only its owner may enter. One that is
    /// there already is only looked at. `owner`: the user and the group that it is for; without
    /// them it is for this process as it is now.
    pub fn make(path: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
        let path = plain(path);
        if let Some(parent) = path.parent() {
            create_dir_all_no_follow(parent)?;
        }
        let (parent, name) = open_parent(&path, trusted_link_owner())?;
        match mkdir_at(parent.as_raw_fd(), &name, 0o700) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let uid = owner.map_or_else(crate::effective_uid, |(uid, _)| uid);
                return check(&lstat_at(parent.as_raw_fd(), &name)?, uid);
            }
            Err(e) => return Err(e),
        }
        let Some((uid, gid)) = owner else { return Ok(()) };
        // SAFETY: `parent` is open, `name` ends with a zero byte, and a link is not followed.
        cvt(unsafe { libc::fchownat(parent.as_raw_fd(), name.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) }).map(drop)
    }

    /// Opens the directory at `path`. A symbolic link, a directory of another user and one that
    /// others may write to are refused.
    pub fn open(path: &Path) -> io::Result<OwnDir> {
        let (parent, name) = open_parent(&plain(path), trusted_link_owner())?;
        check(&lstat_at(parent.as_raw_fd(), &name)?, crate::effective_uid())?;
        let dir = openat(parent.as_raw_fd(), &name, LISTED)?;
        // What has been opened counts, not what was there a moment ago.
        // SAFETY: `stat` is numbers, for which zeroes are valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open, and `st` is writable.
        cvt(unsafe { libc::fstat(dir.as_raw_fd(), &raw mut st) })?;
        check(&st, crate::effective_uid())?;
        Ok(OwnDir(Dir(dir)))
    }

    fn fd(&self) -> &OwnedFd {
        &self.0.0
    }

    /// The device and the inode: two paths may lead to one directory.
    pub fn id(&self) -> io::Result<(u64, u64)> {
        // SAFETY: `stat` is numbers, for which zeroes are valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open, and `st` is writable.
        cvt(unsafe { libc::fstat(self.fd().as_raw_fd(), &raw mut st) })?;
        // (The types of these numbers differ from system to system.)
        #[allow(clippy::unnecessary_cast)]
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    /// Creates the file `name` (parts with single slashes between them) for writing. The directories
    /// on the way are made if they are missing. Fails if there is a file of this name.
    pub fn create(&self, name: &str) -> io::Result<std::fs::File> {
        let path = checked(name)?;
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let create = || openat_create(self.fd().as_raw_fd(), &path, flags, 0o600).map(std::fs::File::from);
        match create() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            done => return done,
        }
        for (at, _) in name.match_indices('/') {
            match mkdir_at(self.fd().as_raw_fd(), &checked(&name[..at])?, 0o700) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        create()
    }

    /// Opens the file `name`, which is there, for writing. No link is followed, and nothing but a file is opened.
    pub fn change(&self, name: &str) -> io::Result<std::fs::File> {
        // (To open a pipe must not hold us up.)
        let flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let file = std::fs::File::from(openat(self.fd().as_raw_fd(), &checked(name)?, flags)?);
        if file.metadata()?.is_file() { Ok(file) } else { Err(io::ErrorKind::NotFound.into()) }
    }

    /// Opens the file `name` for reading. No link is followed.
    pub fn read(&self, name: &str, disk: Disk) -> io::Result<File> {
        match self.0.open(name.as_bytes(), Links::Refuse, &|_| false, disk)? {
            Opened::File(file) => Ok(file),
            Opened::Dir | Opened::Other => Err(io::ErrorKind::NotFound.into()),
        }
    }

    /// Gives the file `from` the name `to`, which another one may have had.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        rename_at(self.fd().as_raw_fd(), &checked(from)?, &checked(to)?)
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        unlink_at(self.fd().as_raw_fd(), &checked(name)?)
    }

    /// Removes the directory `name` if it is empty.
    pub fn remove_dir(&self, name: &str) -> io::Result<()> {
        unlink_dir_at(self.fd().as_raw_fd(), &checked(name)?)
    }

    pub fn stat(&self, name: &str) -> io::Result<Stat> {
        lstat_at(self.fd().as_raw_fd(), &checked(name)?).map(|st| Stat::from(&st))
    }

    /// Goes through the directory `name` below this one, or through this one if that is empty, in no
    /// order, until `each` says that it is enough. What is removed meanwhile may come or not.
    pub fn each(&self, name: &str, each: &mut dyn FnMut(&[u8], &Stat) -> bool) -> io::Result<()> {
        let path = if name.is_empty() { c".".to_owned() } else { checked(name)? };
        let mut dir = Reading::of(openat(self.fd().as_raw_fd(), &path, LISTED)?)?;
        while let Some(entry) = dir.next() {
            if entry == b"." || entry == b".." {
                continue;
            }
            // One that has gone meanwhile is none.
            let Some(st) = dir.lstat(&entry) else { continue };
            if !each(&entry, &Stat::from(&st)) {
                break;
            }
        }
        Ok(())
    }

    /// The bytes of its file system that are free for this process.
    // (The types of these numbers differ from system to system.)
    #[allow(clippy::unnecessary_cast)]
    pub fn free(&self) -> io::Result<u64> {
        // SAFETY: `statvfs` is numbers, for which zeroes are valid.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open, and `st` is writable.
        cvt(unsafe { libc::fstatvfs(self.fd().as_raw_fd(), &raw mut st) })?;
        Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
}

/// A name for the system, made of plain parts.
fn checked(name: &str) -> io::Result<CString> {
    if name.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(CString::new(Path::new(name).as_os_str().as_bytes())?)
}
