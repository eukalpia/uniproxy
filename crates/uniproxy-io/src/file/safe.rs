//! Privileged file operations: opening, creating, replacing, and removing files without following
//! symbolic links owned by another user when writing as root, while allowing reads to follow
//! symbolic links (such as a deploy user's `current -> releases/42`) with regular-file,
//! non-blocking, and size bounds.
//!
//! For writes, creates, removes, and socket ownership/mode changes when the process runs as root
//! (`effective_uid() == 0`), every parent path component is walked with `openat(..., O_NOFOLLOW)`.
//! System links owned by root (such as `/var/run -> /run` or `/tmp -> /private/tmp`) are
//! followed; a link owned by any other user is refused. The final operation runs against the open
//! directory descriptor so nothing can be swapped in between.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sys::{cvt, uninterrupted};

/// For walking directories: only lookup/openat/renameat/unlinkat are needed on the descriptor.
#[cfg(target_os = "linux")]
const WALK_DIR: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const WALK_DIR: libc::c_int = libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// Maximum symbolic links followed while resolving one path, matching Linux `MAXSYMLINKS`.
const MOST_LINKS: usize = 40;

fn error(code: libc::c_int) -> io::Error {
    io::Error::from_raw_os_error(code)
}

pub(super) fn openat(dir: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated; `dir` is an open directory fd or AT_FDCWD.
    let fd = uninterrupted(|| unsafe { libc::openat(dir, name.as_ptr(), flags) } as libc::ssize_t)?;
    // SAFETY: `fd` was just returned by `openat` and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub(super) fn openat_create(dir: RawFd, name: &CStr, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated; `dir` is an open directory fd; `mode` is promoted to
    // `c_uint` for C variadic ABI compatibility across Linux and macOS.
    let fd = uninterrupted(|| unsafe { libc::openat(dir, name.as_ptr(), flags, mode as libc::c_uint) } as libc::ssize_t)?;
    // SAFETY: `fd` was just returned by `openat` and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub(super) fn lstat_at(dir: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct where zeroed bytes are valid before `fstatat` writes it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is open, `name` is NUL-terminated, and `st` is writable.
    cvt(unsafe { libc::fstatat(dir, name.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
    Ok(st)
}

fn readlink_at(dir: RawFd, name: &CStr) -> io::Result<Vec<u8>> {
    let mut to = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `dir` is open, `name` is NUL-terminated, and `to` is writable for `to.len()` bytes.
    let n = uninterrupted(|| unsafe { libc::readlinkat(dir, name.as_ptr(), to.as_mut_ptr().cast(), to.len()) })?;
    if n == to.len() {
        return Err(error(libc::ENAMETOOLONG));
    }
    to.truncate(n);
    Ok(to)
}

pub(super) fn rename_at(dir: RawFd, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is open; `from` and `to` are NUL-terminated.
    cvt(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) }).map(drop)
}

pub(super) fn unlink_at(dir: RawFd, name: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is open; `name` is NUL-terminated.
    cvt(unsafe { libc::unlinkat(dir, name.as_ptr(), 0) }).map(drop)
}

pub(super) fn unlink_dir_at(dir: RawFd, name: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is open; `name` is NUL-terminated.
    cvt(unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) }).map(drop)
}

pub(super) fn mkdir_at(dir: RawFd, name: &CStr, mode: u32) -> io::Result<()> {
    // SAFETY: `dir` is open; `name` is NUL-terminated.
    cvt(unsafe { libc::mkdirat(dir, name.as_ptr(), mode as libc::mode_t) }).map(drop)
}

fn symlink_at(target: &CStr, dir: RawFd, name: &CStr) -> io::Result<()> {
    // SAFETY: `target` and `name` are NUL-terminated; `dir` is open.
    cvt(unsafe { libc::symlinkat(target.as_ptr(), dir, name.as_ptr()) }).map(drop)
}

/// Best-effort fsync of an open directory descriptor (`O_PATH` on Linux cannot be fsynced directly,
/// so open `.` relative to it with `O_RDONLY | O_DIRECTORY`).
fn sync_dir_best_effort(dir: RawFd) {
    if let Ok(fd) = openat(dir, c".", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) {
        let _ = File::from(fd).sync_all();
    }
}

fn single_component(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a single file name"));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file name"))
}

/// Only when running as root do links of another user need to be refused: a non-root process has
/// no privilege to lend them.
pub(super) fn trusted_link_owner() -> Option<u32> {
    (crate::effective_uid() == 0).then_some(0)
}

fn split_components(bytes: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    bytes.split(|&b| b == b'/').filter(|p| !p.is_empty() && *p != b".").map(<[u8]>::to_vec)
}

/// Resolves `path` into an open descriptor for its parent directory and the final file name.
/// Every symbolic link along the parent path is checked against `trusted_uid`: when `Some(uid)`,
/// a link whose owner is not `uid` is refused with `ELOOP`.
pub(super) fn open_parent(path: &Path, trusted_uid: Option<u32>) -> io::Result<(OwnedFd, CString)> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.ends_with(b"/") {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"));
    }
    let absolute = raw.starts_with(b"/");
    let mut parts: VecDeque<Vec<u8>> = split_components(raw).collect();
    let last = parts.pop_back().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    if last == b".." || last == b"." {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path ends in a directory reference"));
    }
    let name = CString::new(last).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let dir = walk_dir(absolute, parts, trusted_uid)?;
    Ok((dir, name))
}

fn walk_dir(absolute: bool, mut parts: VecDeque<Vec<u8>>, trusted_uid: Option<u32>) -> io::Result<OwnedFd> {
    let mut cur = openat(libc::AT_FDCWD, if absolute { c"/" } else { c"." }, WALK_DIR)?;
    let mut links = 0usize;
    while let Some(part) = parts.pop_front() {
        let cpart = CString::new(part).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        match openat(cur.as_raw_fd(), &cpart, WALK_DIR | libc::O_NOFOLLOW) {
            Ok(next) => cur = next,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::EMLINK | libc::ENOTDIR)) => {
                let st = lstat_at(cur.as_raw_fd(), &cpart)?;
                if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
                    return Err(e);
                }
                if let Some(uid) = trusted_uid
                    && st.st_uid != uid
                {
                    return Err(error(libc::ELOOP));
                }
                links += 1;
                if links > MOST_LINKS {
                    return Err(error(libc::ELOOP));
                }
                let target = readlink_at(cur.as_raw_fd(), &cpart)?;
                if target.starts_with(b"/") {
                    cur = openat(libc::AT_FDCWD, c"/", WALK_DIR)?;
                }
                for p in split_components(&target).rev() {
                    parts.push_front(p);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(cur)
}

/// Opens `path` for appending, creating it with `mode` if absent. Parent links owned by another
/// user are refused when running as root; the last component is not followed unless
/// `allow_last_link` is set (for `/dev/stdout`, `/dev/stderr`, `/dev/null`).
pub fn open_append_no_follow(path: &Path, mode: u32, allow_last_link: bool) -> io::Result<File> {
    open_append_as(path, mode, allow_last_link, trusted_link_owner())
}

fn open_append_as(path: &Path, mode: u32, allow_last_link: bool, trusted_uid: Option<u32>) -> io::Result<File> {
    let (dir, name) = open_parent(path, trusted_uid)?;
    let no_follow = if allow_last_link { 0 } else { libc::O_NOFOLLOW };
    let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | no_follow;
    let fd = openat_create(dir.as_raw_fd(), &name, flags, mode)?;
    Ok(File::from(fd))
}

/// Atomically replaces `path` with `bytes` using a newly created temporary file (`O_CREAT | O_EXCL`,
/// `mode`) in the verified parent directory, then `renameat`. A link at `path` is replaced rather
/// than followed; parent links owned by another user are refused when running as root.
pub fn write_atomic_no_follow(path: &Path, bytes: &[u8], mode: u32, sync: bool) -> io::Result<()> {
    write_atomic_as(path, bytes, mode, sync, trusted_link_owner())
}

fn write_atomic_as(path: &Path, bytes: &[u8], mode: u32, sync: bool, trusted_uid: Option<u32>) -> io::Result<()> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let (dir, name) = open_parent(path, trusted_uid)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut tries = 0usize;
    let (tmp_name, mut file) = loop {
        let seq = COUNT.fetch_add(1, Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let prefix = &name.as_bytes()[..name.as_bytes().len().min(180)];
        let mut raw = Vec::with_capacity(prefix.len() + 48);
        raw.push(b'.');
        raw.extend_from_slice(prefix);
        raw.extend_from_slice(format!(".{:x}.{nanos:x}.{seq:x}.tmp", std::process::id()).as_bytes());
        let tmp = CString::new(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in temporary name"))?;
        match openat_create(dir.as_raw_fd(), &tmp, flags, mode) {
            Ok(fd) => break (tmp, File::from(fd)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    };
    let written = file
        .write_all(bytes)
        .and_then(|()| if sync { file.sync_all() } else { Ok(()) });
    drop(file);
    let replaced = written.and_then(|()| rename_at(dir.as_raw_fd(), &tmp_name, &name));
    if replaced.is_err() {
        let _ = unlink_at(dir.as_raw_fd(), &tmp_name);
    } else if sync {
        sync_dir_best_effort(dir.as_raw_fd());
    }
    replaced
}

/// Creates `path` and any missing parent directories without following symbolic links owned by
/// another user when running as root.
pub fn create_dir_all_no_follow(path: &Path) -> io::Result<()> {
    create_dir_all_as(path, trusted_link_owner())
}

fn create_dir_all_as(path: &Path, trusted_uid: Option<u32>) -> io::Result<()> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        return Ok(());
    }
    let mut cur = openat(libc::AT_FDCWD, if raw.starts_with(b"/") { c"/" } else { c"." }, WALK_DIR)?;
    let mut parts: VecDeque<Vec<u8>> = split_components(raw).collect();
    let mut links = 0usize;
    while let Some(part) = parts.pop_front() {
        let is_dotdot = part == b"..";
        let cpart = CString::new(part).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let flags = if is_dotdot { WALK_DIR } else { WALK_DIR | libc::O_NOFOLLOW };
        match openat(cur.as_raw_fd(), &cpart, flags) {
            Ok(next) => cur = next,
            Err(e) if !is_dotdot && e.kind() == io::ErrorKind::NotFound => {
                match mkdir_at(cur.as_raw_fd(), &cpart, 0o755) {
                    Ok(()) => {}
                    Err(m) if m.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(m) => return Err(m),
                }
                cur = openat(cur.as_raw_fd(), &cpart, WALK_DIR | libc::O_NOFOLLOW)?;
            }
            Err(e) if !is_dotdot && matches!(e.raw_os_error(), Some(libc::ELOOP | libc::EMLINK | libc::ENOTDIR)) => {
                let st = lstat_at(cur.as_raw_fd(), &cpart)?;
                if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
                    return Err(e);
                }
                if let Some(uid) = trusted_uid
                    && st.st_uid != uid
                {
                    return Err(error(libc::ELOOP));
                }
                links += 1;
                if links > MOST_LINKS {
                    return Err(error(libc::ELOOP));
                }
                let target = readlink_at(cur.as_raw_fd(), &cpart)?;
                if target.starts_with(b"/") {
                    cur = openat(libc::AT_FDCWD, c"/", WALK_DIR)?;
                }
                for p in split_components(&target).rev() {
                    parts.push_front(p);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Atomically replaces symlink `dir/name` so it points to `target`, refusing symbolic links owned
/// by another user along `dir` when running as root.
pub fn replace_symlink_no_follow(dir: &Path, name: &str, target: &str) -> io::Result<()> {
    replace_symlink_as(dir, name, target, trusted_link_owner())
}

fn replace_symlink_as(dir: &Path, name: &str, target: &str, trusted_uid: Option<u32>) -> io::Result<()> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let cname = single_component(name)?;
    let ctarget = CString::new(target).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in target"))?;
    let raw = dir.as_os_str().as_bytes();
    let dirfd = walk_dir(raw.starts_with(b"/"), split_components(raw).collect(), trusted_uid)?;
    let mut tries = 0usize;
    let tmp_name = loop {
        let seq = COUNT.fetch_add(1, Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let prefix = &name.as_bytes()[..name.len().min(120)];
        let mut tmp_raw = Vec::with_capacity(prefix.len() + 48);
        tmp_raw.push(b'.');
        tmp_raw.extend_from_slice(prefix);
        tmp_raw.extend_from_slice(format!(".{:x}.{nanos:x}.{seq:x}.tmp", std::process::id()).as_bytes());
        let tmp = CString::new(tmp_raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in temporary name"))?;
        match symlink_at(&ctarget, dirfd.as_raw_fd(), &tmp) {
            Ok(()) => break tmp,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    };
    let res = rename_at(dirfd.as_raw_fd(), &tmp_name, &cname);
    if res.is_err() {
        let _ = unlink_at(dirfd.as_raw_fd(), &tmp_name);
    } else {
        sync_dir_best_effort(dirfd.as_raw_fd());
    }
    res
}

/// Removes the named `files` inside `parent/subdir` and then removes `subdir`, refusing symbolic
/// links at `subdir` and (when running as root) symbolic links owned by another user along `parent`.
pub fn remove_subdir_files_no_follow(parent: &Path, subdir: &str, files: &[&str]) -> io::Result<()> {
    remove_subdir_files_as(parent, subdir, files, trusted_link_owner())
}

fn remove_subdir_files_as(parent: &Path, subdir: &str, files: &[&str], trusted_uid: Option<u32>) -> io::Result<()> {
    let csub = single_component(subdir)?;
    let cfiles: Vec<CString> = files.iter().map(|f| single_component(f)).collect::<io::Result<_>>()?;
    let raw = parent.as_os_str().as_bytes();
    let dirfd = walk_dir(raw.starts_with(b"/"), split_components(raw).collect(), trusted_uid)?;
    let subfd = openat(dirfd.as_raw_fd(), &csub, WALK_DIR | libc::O_NOFOLLOW)?;
    for f in &cfiles {
        match unlink_at(subfd.as_raw_fd(), f) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    drop(subfd);
    unlink_dir_at(dirfd.as_raw_fd(), &csub)
}

/// Checks that the verified parent directory of `path` is writable by creating and removing an
/// exclusive probe file there. Refuses parent links owned by another user when running as root.
pub fn check_dir_writable(path: &Path) -> io::Result<()> {
    check_dir_writable_as(path, trusted_link_owner())
}

fn check_dir_writable_as(path: &Path, trusted_uid: Option<u32>) -> io::Result<()> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let (dir, _) = open_parent(path, trusted_uid)?;
    let seq = COUNT.fetch_add(1, Relaxed);
    let probe = CString::new(format!(".uniproxy-check.{}.{seq}", std::process::id()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in probe name"))?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = openat_create(dir.as_raw_fd(), &probe, flags, 0o600)?;
    drop(fd);
    unlink_at(dir.as_raw_fd(), &probe)
}

/// Makes the directory `path` if there is none, and gives it to `uid` and `gid` if nothing is in it: a process
/// that is about to become another user makes the place that it will write to. What is in a directory
/// already is not given away. Links are followed as in [`create_dir_all_no_follow`].
pub fn make_dir_for(path: &Path, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    create_dir_all_no_follow(path)?;
    let (dir, _) = open_parent(&path.join("any"), trusted_link_owner())?;
    let open = || openat(dir.as_raw_fd(), c".", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
    if super::list::is_empty(open()?)? {
        std::os::unix::fs::fchown(open()?, uid, gid)?;
    }
    Ok(())
}

/// Verifies that the parent path of `path` does not traverse a symbolic link owned by another
/// user when running as root.
pub(crate) fn verify_parent_for_bind(path: &Path) -> io::Result<()> {
    open_parent(path, trusted_link_owner()).map(drop)
}

/// Sets ownership and permissions on a Unix domain socket without following symbolic links at the
/// final component or (when running as root) links owned by another user along the parent path.
/// Refuses if `path` is not a socket.
pub(crate) fn set_socket_access(path: &Path, uid: Option<u32>, gid: Option<u32>, mode: u32) -> io::Result<()> {
    set_socket_access_as(path, uid, gid, mode, trusted_link_owner())
}

fn set_socket_access_as(path: &Path, uid: Option<u32>, gid: Option<u32>, mode: u32, trusted_uid: Option<u32>) -> io::Result<()> {
    let (dir, name) = open_parent(path, trusted_uid)?;
    let st = lstat_at(dir.as_raw_fd(), &name)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path is not a unix socket"));
    }
    if uid.is_some() || gid.is_some() {
        let u = uid.map_or((!0u32) as libc::uid_t, |u| u as libc::uid_t);
        let g = gid.map_or((!0u32) as libc::gid_t, |g| g as libc::gid_t);
        // SAFETY: `dir` is open, `name` is NUL-terminated, and AT_SYMLINK_NOFOLLOW avoids links.
        cvt(unsafe { libc::fchownat(dir.as_raw_fd(), name.as_ptr(), u, g, libc::AT_SYMLINK_NOFOLLOW) })?;
    }
    // macOS honors AT_SYMLINK_NOFOLLOW on fchmodat; Linux returns ENOTSUP, so re-verify S_IFSOCK
    // via lstat_at right before fchmodat(..., 0) there.
    #[cfg(target_os = "macos")]
    let chmod_flags = libc::AT_SYMLINK_NOFOLLOW;
    #[cfg(not(target_os = "macos"))]
    let chmod_flags = {
        let st2 = lstat_at(dir.as_raw_fd(), &name)?;
        if st2.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "path is not a unix socket"));
        }
        0
    };
    // SAFETY: `dir` is open and `name` is NUL-terminated.
    cvt(unsafe { libc::fchmodat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t, chmod_flags) })?;
    Ok(())
}

/// Removes `path` only if it is a Unix domain socket (and, when `expected_id` is `Some`, matches
/// that `(dev, ino)`), refusing parent symlinks owned by another user when running as root.
pub(crate) fn unlink_socket_no_follow(path: &Path, expected_id: Option<(u64, u64)>) -> io::Result<()> {
    let (dir, name) = open_parent(path, trusted_link_owner())?;
    let st = lstat_at(dir.as_raw_fd(), &name)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "there is a file of this name that is not a socket"));
    }
    if let Some((dev, ino)) = expected_id
        && (st.st_dev as u64 != dev || st.st_ino as u64 != ino)
    {
        return Ok(());
    }
    unlink_at(dir.as_raw_fd(), &name)
}

/// Opens a regular file for reading without blocking on a FIFO. Symbolic links are followed
/// (including links owned by another user, such as a deploy user's `current -> releases/42`),
/// while non-regular files (FIFOs, devices, sockets, directories) are refused.
pub fn open_regular_read(path: &Path) -> io::Result<File> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    let cpath = CString::new(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let fd = openat(libc::AT_FDCWD, &cpath, flags)?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Opens a regular file for reading without blocking on a FIFO, following symbolic links, and
/// reads at most `most` bytes.
pub(super) fn read_whole_safe(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_read(path)?;
    let mut bytes = Vec::new();
    file.take(most.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err(io::Error::other(format!("longer than {most} bytes")));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::PathBuf;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            // Canonicalize so macOS `/var -> /private/var` (owned by root) does not trigger a
            // synthetic non-root `trusted_uid` check in tests that simulate root vs another user.
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let d = base.join(format!("uniproxy-safe-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parent_link_owned_by_another_user_is_refused_for_writes_creates_and_removes() {
        let dir = Dir::new("parent-link");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        let victim = real.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let generation = real.join("gen-1");
        fs::create_dir(&generation).unwrap();
        fs::write(generation.join("cert.pem"), b"cert").unwrap();
        let link = dir.0.join("via-link");
        symlink(&real, &link).unwrap();

        // Simulate running as root while the link belongs to another user: writes, creates,
        // symlink swaps, and removals through that link are all refused with ELOOP.
        let my_uid = crate::effective_uid();
        let other_uid = my_uid.wrapping_add(1);
        let through = link.join("victim");

        let e = open_append_as(&through, 0o640, false, Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        let e = write_atomic_as(&through, b"pwned", 0o644, false, Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        let e = check_dir_writable_as(&through, Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        let e = create_dir_all_as(&link.join("nested/sub"), Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        let e = replace_symlink_as(&link, "current", "gen-1", Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        let e = remove_subdir_files_as(&link, "gen-1", &["cert.pem"], Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        // Even without a parent uid mismatch, removing a symlink masquerading as a subdir is refused.
        let fake_sub = real.join("fake-sub");
        symlink(&generation, &fake_sub).unwrap();
        let e = remove_subdir_files_as(&real, "fake-sub", &["cert.pem"], Some(my_uid)).unwrap_err();
        assert!(matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR | libc::EMLINK)), "{e}");

        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(generation.join("cert.pem").exists());

        // When the link IS owned by the trusted uid (e.g. root's `/var/run -> /run`), writes work.
        assert!(check_dir_writable_as(&through, Some(my_uid)).is_ok());
        assert!(create_dir_all_as(&link.join("nested/sub"), Some(my_uid)).is_ok());
        assert!(replace_symlink_as(&link, "current", "gen-1", Some(my_uid)).is_ok());
        assert!(write_atomic_as(&through, b"updated", 0o600, true, Some(my_uid)).is_ok());
        assert_eq!(fs::read(&victim).unwrap(), b"updated");
        assert_eq!(fs::metadata(&victim).unwrap().mode() & 0o777, 0o600);
        assert!(remove_subdir_files_as(&link, "gen-1", &["cert.pem", "key.pem"], Some(my_uid)).is_ok());
        assert!(!generation.exists());
    }

    #[test]
    fn final_link_is_refused_for_append_and_replaced_for_atomic_write() {
        let dir = Dir::new("final-link");
        let target = dir.0.join("target");
        fs::write(&target, b"keep").unwrap();
        let link = dir.0.join("log");
        symlink(&target, &link).unwrap();

        let e = open_append_as(&link, 0o640, false, None).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        write_atomic_as(&link, b"123\n", 0o644, false, None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(!fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"123\n");
    }

    #[test]
    fn reads_follow_symlinks_while_enforcing_regular_file_nonblock_and_size_bounds() {
        let dir = Dir::new("read-links");
        let release = dir.0.join("releases/42");
        fs::create_dir_all(&release).unwrap();
        let cert = release.join("cert.pem");
        fs::write(&cert, b"0123456789").unwrap();

        // Deploy-style parent symlink (`current -> releases/42`) and final symlink (`active -> current/cert.pem`).
        let current = dir.0.join("current");
        symlink(&release, &current).unwrap();
        let active = dir.0.join("active.pem");
        symlink(current.join("cert.pem"), &active).unwrap();

        assert_eq!(read_whole_safe(&current.join("cert.pem"), 100).unwrap(), b"0123456789");
        assert_eq!(read_whole_safe(&active, 100).unwrap(), b"0123456789");
        let mut buf = Vec::new();
        open_regular_read(&active).unwrap().read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"0123456789");

        // Size limit still applies through symlinks.
        let e = read_whole_safe(&active, 5).unwrap_err();
        assert!(e.to_string().contains("longer than 5 bytes"), "{e}");

        // Non-regular targets (directories, FIFOs) are still refused without blocking.
        assert!(read_whole_safe(&current, 100).is_err());
        let fifo = dir.0.join("pipe");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let fifo_link = dir.0.join("pipe-link");
        symlink(&fifo, &fifo_link).unwrap();
        assert!(read_whole_safe(&fifo_link, 100).is_err());
    }

    #[test]
    fn a_directory_is_made_and_only_an_empty_one_is_given_away() {
        use std::os::unix::fs::MetadataExt;
        let dir = Dir::new("make-for");
        let place = dir.0.join("a/b");
        let (uid, gid) = (crate::effective_uid(), fs::metadata(&dir.0).unwrap().gid());
        make_dir_for(&place, Some(uid), Some(gid)).unwrap();
        assert!(place.is_dir());
        make_dir_for(&place, Some(uid), None).unwrap();
        // Only root may give something to somebody else, so an attempt is seen by its failure.
        let other = uid + 1;
        if uid != 0 {
            assert!(make_dir_for(&place, Some(other), None).is_err());
        }
        fs::write(place.join("mine"), b"").unwrap();
        make_dir_for(&place, Some(other), None).unwrap();
        assert_eq!(fs::metadata(&place).unwrap().uid(), uid);
    }

    #[test]
    fn set_socket_access_refuses_non_sockets_and_untrusted_parent_links() {
        let dir = Dir::new("sock-access");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        let file = real.join("plain");
        fs::write(&file, b"hi").unwrap();
        let sock_path = real.join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let link = dir.0.join("via-link");
        symlink(&real, &link).unwrap();

        // Refuses regular files and symlinks.
        let e = set_socket_access_as(&file, None, None, 0o600, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let sym = real.join("sym.sock");
        symlink(&sock_path, &sym).unwrap();
        let e = set_socket_access_as(&sym, None, None, 0o600, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);

        // Refuses traversing a parent link owned by another uid.
        let my_uid = crate::effective_uid();
        let other_uid = my_uid.wrapping_add(1);
        let e = set_socket_access_as(&link.join("s.sock"), None, None, 0o600, Some(other_uid)).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");

        // Succeeds on a real socket through a trusted parent link and updates its mode.
        set_socket_access_as(&link.join("s.sock"), None, None, 0o600, Some(my_uid)).unwrap();
        assert_eq!(fs::symlink_metadata(&sock_path).unwrap().mode() & 0o777, 0o600);
    }
}
