//! Opening a name so that it does not lead out of a directory.
//!
//! The kernel sees to that, not a comparison of strings: Linux has `openat2` for it. Elsewhere, and
//! on a Linux that is too old or in a sandbox that does not know the call, the name is walked one
//! part at a time, and every link on the way is read and resolved here. What is walked is held
//! open, so that nobody can put another directory in its place meanwhile.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::{Disk, Links};
use crate::sys::uninterrupted;

/// For what may be anything: a pipe nobody writes to must not hold us up, and a terminal must not
/// become ours.
const ANY: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

/// For a directory of which nothing is needed but to go on from there.
#[cfg(target_os = "linux")]
const PASS: libc::c_int = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const PASS: libc::c_int = libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC;

/// Links on the way to one file, as many as Linux follows.
const MOST_LINKS: usize = 40;

fn error(code: libc::c_int) -> io::Error {
    io::Error::from_raw_os_error(code)
}

pub(super) fn root(path: &Path, disk: Disk) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    #[cfg(target_os = "linux")]
    if let Some(done) = kernel::open(libc::AT_FDCWD, &path, PASS, 0, disk) {
        return done;
    }
    match disk {
        Disk::Never => Err(io::ErrorKind::WouldBlock.into()),
        Disk::Wait => openat(libc::AT_FDCWD, &path, PASS),
    }
}

/// `may`: whether a link may lead to the file or directory of this name below `dir`. It is asked with
/// [`Links::Inside`] only.
pub(super) fn beneath(dir: BorrowedFd<'_>, name: &[u8], links: Links, may: &dyn Fn(&[u8]) -> bool, disk: Disk) -> io::Result<OwnedFd> {
    let path = checked(name)?;
    #[cfg(target_os = "linux")]
    {
        let how = match links {
            // The kernel does not say where a link has led.
            Links::Inside | Links::Refuse => libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS,
            Links::Follow => 0,
        };
        match kernel::open(dir.as_raw_fd(), &path, ANY, how, disk) {
            Some(Err(e)) if links == Links::Inside && e.raw_os_error() == Some(libc::ELOOP) => {}
            Some(done) => return done,
            None => {}
        }
    }
    match (disk, links) {
        (Disk::Never, _) => Err(io::ErrorKind::WouldBlock.into()),
        (Disk::Wait, Links::Follow) => openat(dir.as_raw_fd(), &path, ANY),
        (Disk::Wait, Links::Inside) => walk(dir, name, Some(may)),
        (Disk::Wait, Links::Refuse) => walk(dir, name, None),
    }
}

/// `name` for the system, if it is made of plain parts. Whoever calls has seen to that already;
/// what leads out of a directory is worth a second look.
fn checked(name: &[u8]) -> io::Result<CString> {
    if name.is_empty() {
        return Ok(c".".to_owned());
    }
    if name.split(|b| *b == b'/').any(|part| matches!(part, b"" | b"." | b"..")) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(CString::new(name)?)
}

fn openat(dir: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `name` ends with a zero byte; `dir` is open or AT_FDCWD.
    let fd = uninterrupted(|| unsafe { libc::openat(dir, name.as_ptr(), flags) } as libc::ssize_t)?;
    // SAFETY: the call has just opened it, and nobody else knows of it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Where the link `name` leads, or `None` if it is not a link.
fn read_link(dir: RawFd, name: &CStr) -> io::Result<Option<Vec<u8>>> {
    let mut to = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `name` ends with a zero byte, and `to` is writable for the length that is passed.
    match uninterrupted(|| unsafe { libc::readlinkat(dir, name.as_ptr(), to.as_mut_ptr().cast(), to.len()) }) {
        // It may be cut off.
        Ok(n) if n == to.len() => Err(error(libc::ENAMETOOLONG)),
        Ok(n) => {
            to.truncate(n);
            Ok(Some(to))
        }
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether a link may lead to the file of this name.
type May<'a> = &'a dyn Fn(&[u8]) -> bool;

/// A directory on the way, by the name it has in the one before.
struct Step {
    dir: OwnedFd,
    name: Vec<u8>,
}

/// Goes from `root` along `name` one part at a time. Links are followed to where they `may` lead, or not
/// at all.
fn walk(root: BorrowedFd<'_>, name: &[u8], may: Option<May<'_>>) -> io::Result<OwnedFd> {
    let mut parts: VecDeque<Vec<u8>> = parts_of(name).collect();
    // The directories below `root` that lead to where we are: `..` goes back to the one before,
    // whatever has been renamed meanwhile, and there is none before the first.
    let mut way: Vec<Step> = Vec::new();
    let mut links = 0;
    let checked = |fd: OwnedFd, way: &[Step], last: Option<&[u8]>, links: usize| {
        let names: Vec<&[u8]> = way.iter().map(|step| step.name.as_slice()).chain(last).collect();
        let good = links == 0 || may.is_some_and(|may| may(&names.join(&b'/')));
        if good { Ok(fd) } else { Err(error(libc::EXDEV)) }
    };
    while let Some(part) = parts.pop_front() {
        if part == b".." {
            way.pop().ok_or_else(|| error(libc::EXDEV))?;
            continue;
        }
        let here = way.last().map_or(root, |step| step.dir.as_fd()).as_raw_fd();
        let part = CString::new(part)?;
        let flags = if parts.is_empty() { ANY } else { PASS };
        match openat(here, &part, flags | libc::O_NOFOLLOW) {
            Ok(last) if parts.is_empty() => return checked(last, &way, Some(part.as_bytes()), links),
            Ok(dir) => way.push(Step { dir, name: part.into_bytes() }),
            // Every system has its own word for a link here; Linux says that it is no directory.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::EMLINK | libc::ENOTDIR)) => {
                let Some(to) = read_link(here, &part)? else { return Err(e) };
                links += 1;
                if may.is_none() || links > MOST_LINKS {
                    return Err(error(libc::ELOOP));
                }
                if to.first() == Some(&b'/') {
                    return Err(error(libc::EXDEV));
                }
                for part in parts_of(&to).rev() {
                    parts.push_front(part);
                }
            }
            Err(e) => return Err(e),
        }
    }
    let last = openat(way.last().map_or(root, |step| step.dir.as_fd()).as_raw_fd(), c".", ANY)?;
    checked(last, &way, None, links)
}

fn parts_of(name: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    name.split(|b| *b == b'/').filter(|part| !matches!(*part, b"" | b".")).map(<[u8]>::to_vec)
}

#[cfg(target_os = "linux")]
mod kernel {
    use std::ffi::CStr;
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::sync::OnceLock;

    use super::Disk;
    use crate::sys::{uninterrupted, would_block};

    /// The kernel gives up when something on the way to a `..` is renamed at that moment, and says
    /// that one may try again.
    const TRIES: usize = 16;

    struct Can {
        open: bool,
        /// Tell whether it has the name in memory.
        cached: bool,
    }

    fn can() -> &'static Can {
        static CAN: OnceLock<Can> = OnceLock::new();
        CAN.get_or_init(|| {
            let try_with = |how| openat2(libc::AT_FDCWD, c"/", super::PASS, libc::RESOLVE_NO_MAGICLINKS | how);
            let open = try_with(0).is_ok();
            let cached = open && try_with(libc::RESOLVE_CACHED).map_or_else(|e| would_block(&e), |_| true);
            Can { open, cached }
        })
    }

    /// `None` if the kernel cannot do that.
    pub fn open(dir: RawFd, name: &CStr, flags: libc::c_int, how: u64, disk: Disk) -> Option<io::Result<OwnedFd>> {
        let can = can();
        // What /proc has for links leads to anywhere without a name on the way.
        let how = how | libc::RESOLVE_NO_MAGICLINKS;
        match disk {
            Disk::Never if can.cached => Some(openat2(dir, name, flags, how | libc::RESOLVE_CACHED)),
            Disk::Wait if can.open => {
                let mut tries = (0..TRIES).map(|_| openat2(dir, name, flags, how));
                tries.find(|r| !matches!(r, Err(e) if would_block(e))).or_else(|| Some(Err(super::error(libc::EBUSY))))
            }
            _ => None,
        }
    }

    fn openat2(dir: RawFd, name: &CStr, flags: libc::c_int, resolve: u64) -> io::Result<OwnedFd> {
        // SAFETY: `open_how` is three numbers, for which zeroes mean "nothing asked".
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags as u64;
        how.resolve = resolve;
        let size = std::mem::size_of::<libc::open_how>();
        // SAFETY: `name` ends with a zero byte, `how` lives as long as the call and has `size` bytes.
        let call = || unsafe { libc::syscall(libc::SYS_openat2, dir, name.as_ptr(), &raw const how, size) };
        let fd = uninterrupted(|| call() as libc::ssize_t)?;
        // SAFETY: the call has just opened it, and nobody else knows of it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;

    /// The walk is what other systems use; it must agree with `openat2` where there is one.
    #[test]
    fn the_walk_and_the_kernel_agree() {
        let top = std::env::temp_dir().join(format!("uniproxy-walk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("root/a/b")).unwrap();
        fs::write(top.join("secret"), "secret").unwrap();
        fs::write(top.join("root/f"), "f").unwrap();
        fs::write(top.join("root/a/b/g"), "g").unwrap();
        let link = |to: &str, name: &str| std::os::unix::fs::symlink(to, top.join("root").join(name)).unwrap();
        link("a/b/g", "to-g");
        link("a/b", "to-b");
        link("../../f", "a/b/up");
        link("..", "out");
        link("../secret", "leak");
        link("a/../../secret", "leak-by-detour");
        link("../root/f", "out-and-in");
        link("/etc/passwd", "absolute");
        link("round", "round");
        link("../..", "a/b/top");
        link("nothing", "dangling");
        let root = root(&top.join("root"), Disk::Wait).unwrap();
        let look = |r: io::Result<OwnedFd>| match r {
            Ok(fd) => {
                let mut f = fs::File::from(fd);
                let mut s = String::new();
                if f.metadata().unwrap().is_dir() { Ok("dir".to_owned()) } else { f.read_to_string(&mut s).map(|_| s).map_err(|_| 0) }
            }
            Err(e) => Err(e.raw_os_error().unwrap_or(-1)),
        };
        let good: &[(&str, &str)] = &[
            ("", "dir"), ("f", "f"), ("a", "dir"), ("a/b/g", "g"), ("to-g", "g"), ("to-b/g", "g"), ("to-b", "dir"), ("a/b/up", "f"),
            ("to-b/up", "f"), ("a/b/top", "dir"), ("a/b/top/f", "f"),
        ];
        let leaving = ["out", "out/secret", "leak", "leak-by-detour", "out-and-in", "absolute"];
        let bad = [("round", libc::ELOOP), ("round/f", libc::ELOOP), ("dangling", libc::ENOENT), ("none", libc::ENOENT), ("f/x", libc::ENOTDIR), ("a/none/x", libc::ENOENT)];
        let all = good.iter().map(|(n, w)| (*n, Ok((*w).to_owned())));
        let all = all.chain(leaving.iter().map(|n| (*n, Err(libc::EXDEV)))).chain(bad.iter().map(|(n, e)| (*n, Err(*e))));
        for (name, want) in all {
            assert_eq!(look(walk(root.as_fd(), name.as_bytes(), Some(&|_| true))), want, "walk {name}");
            assert_eq!(look(beneath(root.as_fd(), name.as_bytes(), Links::Inside, &|_| true, Disk::Wait)), want, "beneath {name}");
        }
        // Where a link leads is told by the names that are there without it.
        for (name, real) in [("to-g", "a/b/g"), ("to-b/g", "a/b/g"), ("to-b", "a/b"), ("a/b/up", "f"), ("a/b/top", ""), ("a/b/top/a", "a")] {
            let asked = std::cell::RefCell::new(Vec::new());
            let refuse = |real: &[u8]| {
                asked.borrow_mut().push(String::from_utf8(real.to_vec()).unwrap());
                false
            };
            assert_eq!(look(beneath(root.as_fd(), name.as_bytes(), Links::Inside, &refuse, Disk::Wait)), Err(libc::EXDEV), "{name}");
            assert_eq!(*asked.borrow(), [real], "{name}");
        }
        assert_eq!(look(beneath(root.as_fd(), b"a/b/g", Links::Inside, &|_| false, Disk::Wait)), Ok("g".to_owned()), "there is no link");
        for name in ["to-g", "to-b/g", "leak", "absolute", "round"] {
            assert_eq!(look(walk(root.as_fd(), name.as_bytes(), None)), Err(libc::ELOOP), "walk {name} without links");
            assert_eq!(look(beneath(root.as_fd(), name.as_bytes(), Links::Refuse, &|_| true, Disk::Wait)), Err(libc::ELOOP), "{name} without links");
        }
        assert_eq!(look(walk(root.as_fd(), b"a/b/g", None)), Ok("g".to_owned()));
        assert_eq!(look(beneath(root.as_fd(), b"leak", Links::Follow, &|_| false, Disk::Wait)), Ok("secret".to_owned()));
        fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn a_name_is_made_of_plain_parts() {
        for name in ["/", "/etc/passwd", "a//b", "a/", ".", "..", "a/..", "../a", "a/./b", "a\0b"] {
            assert_eq!(checked(name.as_bytes()).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        for name in ["a", "a/b", "...", "..a/.b", "a b", "\u{fc}"] {
            assert_eq!(checked(name.as_bytes()).unwrap().as_bytes(), name.as_bytes());
        }
    }
}
