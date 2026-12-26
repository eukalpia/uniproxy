//! The name of a unix socket. The directory it is in is held open from the first look to the last
//! change: whatever the path leads to meanwhile, nothing is changed anywhere else.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::safe::{lstat_at, open_parent, trusted_link_owner, unlink_at};
use crate::sys::cvt;

#[derive(Debug)]
pub(crate) struct SocketName {
    dir: OwnedFd,
    name: CString,
}

impl SocketName {
    /// As root no link of another user is followed on the way to the directory.
    pub(crate) fn at(path: &Path) -> io::Result<SocketName> {
        SocketName::found_by(path, trusted_link_owner())
    }

    fn found_by(path: &Path, trusted_uid: Option<u32>) -> io::Result<SocketName> {
        let (dir, name) = open_parent(path, trusted_uid)?;
        Ok(SocketName { dir, name })
    }

    /// Whether there is a socket. An error if there is something else.
    pub(crate) fn is_taken(&self) -> io::Result<bool> {
        match lstat_at(self.dir.as_raw_fd(), &self.name) {
            Ok(st) if is_socket(&st) => Ok(true),
            Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "there is a file of this name that is not a socket")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Makes sure that `path` still leads to the socket in the directory that was found, and to no other place.
    pub(crate) fn is_what_stands_at(&self, path: &Path) -> io::Result<()> {
        let moved = || io::Error::other("the directory of the unix socket has been changed meanwhile");
        let held = lstat_at(self.dir.as_raw_fd(), &self.name).map_err(|_| moved())?;
        let there = std::fs::symlink_metadata(path).map_err(|_| moved())?;
        // (The types of these numbers differ from system to system.)
        #[allow(clippy::unnecessary_cast)]
        let is_same = (held.st_dev as u64, held.st_ino as u64) == (there.dev(), there.ino());
        if is_same && is_socket(&held) { Ok(()) } else { Err(moved()) }
    }

    /// Removes the socket; if `id` says which one (device and inode), no other.
    pub(crate) fn remove(&self, id: Option<(u64, u64)>) -> io::Result<()> {
        let st = lstat_at(self.dir.as_raw_fd(), &self.name)?;
        if !is_socket(&st) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "there is a file of this name that is not a socket"));
        }
        // (The types of these numbers differ from system to system.)
        #[allow(clippy::unnecessary_cast)]
        if id.is_some_and(|id| id != (st.st_dev as u64, st.st_ino as u64)) {
            return Ok(());
        }
        unlink_at(self.dir.as_raw_fd(), &self.name)
    }

    /// Gives the socket its owner, its group and its mode. Anything else that has this name is left as it is.
    pub(crate) fn set_access(&self, uid: Option<u32>, gid: Option<u32>, mode: u32) -> io::Result<()> {
        set_access(self, uid.unwrap_or(!0), gid.unwrap_or(!0), mode)
    }
}

fn is_socket(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFSOCK
}

fn no_socket() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "path is not a unix socket")
}

/// The file itself is opened, looked at and changed: what has been looked at is what is changed. (`fchmodat`
/// of Linux cannot be told to leave links alone.)
#[cfg(target_os = "linux")]
fn set_access(at: &SocketName, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let file = super::safe::openat(at.dir.as_raw_fd(), &at.name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)?;
    // SAFETY: a structure of numbers, for which zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open, and `st` is writable.
    cvt(unsafe { libc::fstat(file.as_raw_fd(), &raw mut st) })?;
    if !is_socket(&st) {
        return Err(no_socket());
    }
    // One that has just been made has no other name.
    if st.st_nlink > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the unix socket has another name too"));
    }
    if (uid, gid) != (!0, !0) {
        // SAFETY: `file` is open, and an empty name with this flag means the file itself.
        cvt(unsafe { libc::fchownat(file.as_raw_fd(), c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) })?;
    }
    change_mode(&file, mode)
}

/// The mode of a file that is open by its place only (`O_PATH`), which `fchmod` refuses.
#[cfg(target_os = "linux")]
fn change_mode(file: &OwnedFd, mode: u32) -> io::Result<()> {
    let own = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the name ends with a zero byte. It leads to the open file, not to a name of it.
    let through_proc = cvt(unsafe { libc::fchmodat(libc::AT_FDCWD, own.as_ptr(), mode as libc::mode_t, 0) });
    match through_proc {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        done => return done.map(drop),
    }
    change_mode_in_place(file, mode)
}

/// The same where /proc is not mounted: with `fchmodat2`, which came with Linux 6.6 and takes such a file. An older
/// system has no way to it that a link could not lead elsewhere.
#[cfg(target_os = "linux")]
fn change_mode_in_place(file: &OwnedFd, mode: u32) -> io::Result<()> {
    /// The same number on every machine. (`libc` does not have it for all of them.)
    const FCHMODAT2: libc::c_long = 452;
    let (fd, mode, itself) = (file.as_raw_fd(), mode as libc::c_uint, libc::AT_EMPTY_PATH as libc::c_uint);
    // SAFETY: `file` is open, the name is empty and ends with a zero byte, and the rest are numbers.
    match cvt(unsafe { libc::syscall(FCHMODAT2, fd, c"".as_ptr(), mode, itself) } as libc::c_int) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {
            Err(io::Error::new(io::ErrorKind::Unsupported, "cannot set the mode of a unix socket: that takes /proc, which is not mounted, or Linux 6.6"))
        }
        done => done.map(drop),
    }
}

/// These systems change a link itself when they are told not to follow it.
#[cfg(not(target_os = "linux"))]
fn set_access(at: &SocketName, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let (dir, name) = (at.dir.as_raw_fd(), at.name.as_ptr());
    if !is_socket(&lstat_at(dir, &at.name)?) {
        return Err(no_socket());
    }
    if (uid, gid) != (!0, !0) {
        // SAFETY: `dir` is open, and `name` ends with a zero byte.
        cvt(unsafe { libc::fchownat(dir, name, uid, gid, libc::AT_SYMLINK_NOFOLLOW) })?;
    }
    // SAFETY: as above.
    cvt(unsafe { libc::fchmodat(dir, name, mode as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) }).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            // (`/var` of macOS is a link of root.)
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let d = base.join(format!("uniproxy-sockname-{tag}-{}", std::process::id()));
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

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn only_a_socket_gets_rights_and_no_link_of_another_user_leads_to_it() {
        let dir = Dir::new("access");
        let real = dir.0.join("real");
        fs::create_dir(&real).unwrap();
        let file = real.join("plain");
        fs::write(&file, b"hi").unwrap();
        let path = real.join("s.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let link = dir.0.join("via-link");
        symlink(&real, &link).unwrap();
        let to_socket = real.join("sym.sock");
        symlink(&path, &to_socket).unwrap();
        for other in [&file, &to_socket] {
            let e = SocketName::at(other).unwrap().set_access(None, None, 0o600).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{}", other.display());
        }
        // A link to the directory counts by its owner.
        let me = crate::effective_uid();
        let e = SocketName::found_by(&link.join("s.sock"), Some(me.wrapping_add(1))).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");
        let gid = fs::metadata(&path).unwrap().gid();
        for wanted in [0o600, 0o666, 0o660] {
            SocketName::found_by(&link.join("s.sock"), Some(me)).unwrap().set_access(Some(me), Some(gid), wanted).unwrap();
            assert_eq!(mode(&path), wanted);
        }
    }

    /// Another directory that takes the name of the one that was looked at is not touched.
    #[test]
    fn the_directory_stays_the_one_that_was_found() {
        let dir = Dir::new("held");
        let (first, moved) = (dir.0.join("run"), dir.0.join("moved"));
        fs::create_dir(&first).unwrap();
        let path = first.join("s.sock");
        let _ours = UnixListener::bind(&path).unwrap();
        let at = SocketName::at(&path).unwrap();
        fs::rename(&first, &moved).unwrap();
        fs::create_dir(&first).unwrap();
        let _other = UnixListener::bind(&path).unwrap();
        let before = mode(&path);
        at.set_access(None, None, 0o606).unwrap();
        assert_eq!((mode(&moved.join("s.sock")), mode(&path)), (0o606, before));
        assert!(at.is_what_stands_at(&path).is_err(), "the path leads to the other one");
        at.is_what_stands_at(&moved.join("s.sock")).unwrap();
        at.remove(None).unwrap();
        assert!(path.exists() && !moved.join("s.sock").exists());
        assert!(!at.is_taken().unwrap());
        assert!(at.is_what_stands_at(&path).is_err() && at.is_what_stands_at(&moved.join("s.sock")).is_err());
    }

    /// The name stands for a socket and for a link in turn, all the time.
    #[test]
    fn only_what_is_a_socket_is_changed_while_the_name_moves() {
        let dir = Dir::new("swap");
        let victim = dir.0.join("victim");
        fs::write(&victim, b"").unwrap();
        fs::set_permissions(&victim, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let place = dir.0.join("s.sock");
        let (socket, link) = (dir.0.join("a"), dir.0.join("b"));
        let _listener = UnixListener::bind(&socket).unwrap();
        symlink(&victim, &link).unwrap();
        let at = SocketName::at(&place).unwrap();
        let over = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !over.load(Relaxed) {
                    // (Never two names of the socket at a time.)
                    fs::rename(&socket, &place).unwrap();
                    fs::rename(&place, &socket).unwrap();
                    fs::rename(&link, &place).unwrap();
                    fs::rename(&place, &link).unwrap();
                }
            });
            let mut set = 0;
            for _ in 0..200_000 {
                set += u32::from(at.set_access(None, None, 0o666).is_ok());
                if mode(&victim) != 0o600 || set > 2000 {
                    break;
                }
            }
            over.store(true, Relaxed);
        });
        assert_eq!(mode(&victim), 0o600);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn without_proc_the_mode_is_set_if_the_system_can() {
        let dir = Dir::new("in-place");
        let (path, link) = (dir.0.join("s.sock"), dir.0.join("link"));
        let _listener = UnixListener::bind(&path).unwrap();
        symlink(&path, &link).unwrap();
        let place = |path: &Path| {
            let at = SocketName::at(path).unwrap();
            super::super::safe::openat(at.dir.as_raw_fd(), &at.name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC).unwrap()
        };
        // SAFETY: the name ends with a zero byte, and there is no directory with this number.
        let there_is_none = unsafe { libc::syscall(452, -1, c"x".as_ptr(), 0, 0) };
        let can = there_is_none == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF);
        let before = mode(&path);
        for wanted in [0o600, 0o666, 0o640] {
            match change_mode_in_place(&place(&path), wanted) {
                Ok(()) => assert_eq!((can, mode(&path)), (true, wanted)),
                Err(e) => assert!(!can && e.to_string().contains("6.6") && mode(&path) == before, "{e}"),
            }
        }
        // A link is not followed.
        let before = mode(&path);
        let _ = change_mode_in_place(&place(&link), 0o777);
        assert_eq!(mode(&path), before);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_that_has_another_name_is_left_as_it_is() {
        let dir = Dir::new("names");
        let (one, two) = (dir.0.join("one"), dir.0.join("two"));
        let _listener = UnixListener::bind(&one).unwrap();
        let before = mode(&one);
        fs::hard_link(&one, &two).unwrap();
        assert!(SocketName::at(&two).unwrap().set_access(None, None, 0o666).is_err());
        assert_eq!(mode(&one), before);
    }

    #[test]
    fn only_the_socket_that_is_meant_is_removed() {
        let dir = Dir::new("remove");
        let path = dir.0.join("s.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let at = SocketName::at(&path).unwrap();
        let m = fs::symlink_metadata(&path).unwrap();
        at.remove(Some((m.dev(), m.ino() + 1))).unwrap();
        assert!(path.exists());
        at.remove(Some((m.dev(), m.ino()))).unwrap();
        assert!(!path.exists());
        fs::write(&path, b"").unwrap();
        assert!(at.remove(None).is_err() && at.is_taken().is_err() && path.exists());
    }
}
