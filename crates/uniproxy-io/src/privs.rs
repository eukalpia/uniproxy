//! Dropping root after the listening sockets are open (HAProxy `user`, `group`, `chroot`).
//!
//! Order matters and every step is checked: look up the user and group (before chroot, while
//! /etc is still visible), chroot + chdir("/"), set the supplementary groups, the group, and
//! only then the user. Afterwards we verify that root cannot be regained: a setuid(0) that
//! succeeds means the drop did not happen, and we refuse to run.

use std::ffi::{CStr, CString};
use std::io;
use std::path::Path;

/// A resolved user (and its primary group).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))
}

/// Room for the strings of one entry: what nearly all need, and what a group with very many members takes.
const ROOM: usize = 16 * 1024;
const MOST_ROOM: usize = 64 << 20;

/// One entry of the user or the group database. `ask` gets room for its strings, more of it if that was not
/// enough (`ERANGE`), and gives the number of an error.
fn entry<T>(mut ask: impl FnMut(&mut [u8]) -> Result<Option<T>, libc::c_int>) -> Result<Option<T>, libc::c_int> {
    let mut room = vec![0u8; ROOM];
    loop {
        match ask(&mut room) {
            Err(libc::EINTR) => {}
            Err(libc::ERANGE) if room.len() < MOST_ROOM => room = vec![0; room.len() * 4],
            done => return done,
        }
    }
}

type AskUser<'a> = &'a dyn Fn(&mut libc::passwd, &mut [u8], &mut *mut libc::passwd) -> libc::c_int;

/// `ask` is one of the two calls that find a user.
fn user(ask: AskUser<'_>) -> Result<Option<Account>, libc::c_int> {
    entry(|room| {
        // SAFETY: an all-zero passwd is a valid out-parameter.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        match ask(&mut pw, room, &mut out) {
            0 if out.is_null() => Ok(None),
            0 => {
                // SAFETY: on success pw_name points into `room`, which is still there, and ends with a zero byte.
                let name = unsafe { CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned();
                Ok(Some(Account { uid: pw.pw_uid, gid: pw.pw_gid, name }))
            }
            code => Err(code),
        }
    })
}

/// Nobody has this name, or (an error that says something else) nobody can tell.
fn unknown(what: &str, name: &str, why: Option<libc::c_int>) -> io::Error {
    match why {
        // (With these some systems say that there is no such entry.)
        None | Some(libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM) => io::Error::new(io::ErrorKind::NotFound, format!("no such {what}: {name}")),
        Some(code) => {
            let e = io::Error::from_raw_os_error(code);
            io::Error::new(e.kind(), format!("cannot look up the {what} {name}: {e}"))
        }
    }
}

/// Looks up a user by name, or by number (`"1000"`). A number that belongs to nobody is its own group.
pub fn lookup_user(name: &str) -> io::Result<Account> {
    let c = cstr(name)?;
    // SAFETY: a valid C string, out-parameters, and room with its length.
    let by_name = user(&|pw, room, out| unsafe { libc::getpwnam_r(c.as_ptr(), pw, room.as_mut_ptr().cast(), room.len(), out) });
    let why = match by_name {
        Ok(Some(account)) => return Ok(account),
        Ok(None) => None,
        Err(code) => Some(code),
    };
    let uid = name.parse::<u32>().map_err(|_| unknown("user", name, why))?;
    // SAFETY: out-parameters, and room with its length.
    let by_number = user(&|pw, room, out| unsafe { libc::getpwuid_r(uid, pw, room.as_mut_ptr().cast(), room.len(), out) });
    Ok(by_number.ok().flatten().unwrap_or_else(|| Account { uid, gid: uid, name: name.to_string() }))
}

/// Looks up a group by name, or by number.
pub fn lookup_group(name: &str) -> io::Result<u32> {
    let c = cstr(name)?;
    let found = entry(|room| {
        // SAFETY: an all-zero group is a valid out-parameter.
        let mut gr: libc::group = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::group = std::ptr::null_mut();
        // SAFETY: a valid C string, out-parameters, and room with its length.
        match unsafe { libc::getgrnam_r(c.as_ptr(), &mut gr, room.as_mut_ptr().cast(), room.len(), &mut out) } {
            0 => Ok((!out.is_null()).then_some(gr.gr_gid)),
            code => Err(code),
        }
    });
    let why = match found {
        Ok(Some(gid)) => return Ok(gid),
        Ok(None) => None,
        Err(code) => Some(code),
    };
    name.parse::<u32>().map_err(|_| unknown("group", name, why))
}

/// What to drop to. `None` fields keep the current value.
#[derive(Debug, Clone, Default)]
pub struct Drop {
    pub user: Option<Account>,
    pub group: Option<u32>,
    pub chroot: Option<std::path::PathBuf>,
    pub keep: Rights,
}

/// Rights of root that outlive the change to another user (capabilities of Linux; other systems
/// have none of what they are for).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rights {
    /// `CAP_NET_ADMIN`: marking packets.
    pub net_admin: bool,
    /// `CAP_NET_BIND_SERVICE`: connecting from a port below 1024.
    pub net_bind_service: bool,
    /// `CAP_NET_RAW`: connecting from an address of somebody else, or through one interface.
    pub net_raw: bool,
}

impl Rights {
    /// The bits of the kernel's sets.
    #[cfg(target_os = "linux")]
    fn bits(self) -> u32 {
        const CAP_NET_BIND_SERVICE: u32 = 10;
        const CAP_NET_ADMIN: u32 = 12;
        const CAP_NET_RAW: u32 = 13;
        let bit = |on: bool, n: u32| u32::from(on) << n;
        bit(self.net_bind_service, CAP_NET_BIND_SERVICE) | bit(self.net_admin, CAP_NET_ADMIN) | bit(self.net_raw, CAP_NET_RAW)
    }

    /// Before the user changes: this thread, and those that it starts later, do not lose all.
    fn hold(self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self != Rights::default() {
            // SAFETY: this option takes a number.
            check(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1 as libc::c_ulong) }, "prctl(PR_SET_KEEPCAPS)")?;
        }
        Ok(())
    }

    /// After it: these and no others, as far as root had them (in a container it may have less).
    fn take(self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self != Rights::default() {
            #[repr(C)]
            struct Header {
                version: u32,
                pid: libc::c_int,
            }
            #[repr(C)]
            #[derive(Clone, Copy, Default)]
            struct Data {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            // _LINUX_CAPABILITY_VERSION_3: two sets of 32 bits each; pid 0 is the calling thread.
            let mut header = Header { version: 0x2008_0522, pid: 0 };
            let mut had = [Data::default(); 2];
            // SAFETY: both structures have the layout of the kernel's for this version, of which it
            // writes two sets. (It writes the version if it does not know ours, and then fails.)
            check(unsafe { libc::syscall(libc::SYS_capget, &raw mut header, had.as_mut_ptr()) } as libc::c_int, "capget")?;
            let bits = self.bits() & had[0].permitted;
            let ours = [Data { effective: bits, permitted: bits, inheritable: 0 }, Data::default()];
            // SAFETY: as above; the sets are only read.
            check(unsafe { libc::syscall(libc::SYS_capset, &raw mut header, ours.as_ptr()) } as libc::c_int, "capset")?;
            // SAFETY: this option takes a number.
            check(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0 as libc::c_ulong) }, "prctl(PR_SET_KEEPCAPS)")?;
        }
        Ok(())
    }
}

fn check(r: libc::c_int, what: &str) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        Err(io::Error::new(e.kind(), format!("{what}: {e}")))
    }
}

/// Applies `d` to the whole process. On Linux the kernel keeps credentials per thread;
/// glibc and musl broadcast setuid/setgid to every thread they created (all std threads),
/// so threads started earlier are covered too. Call it after every privileged step (binding
/// ports below 1024, reading root-only key files) and before serving traffic.
pub fn drop_privileges(d: &Drop) -> io::Result<()> {
    let gid = d.group.or(d.user.as_ref().map(|u| u.gid));
    if let Some(u) = &d.user {
        let name = cstr(&u.name)?;
        // Supplementary groups of the user (or none): never keep root's groups.
        // SAFETY: valid C string; the group id is plain data.
        #[cfg(target_os = "macos")]
        let r = unsafe { libc::initgroups(name.as_ptr(), gid.unwrap_or(u.gid) as libc::c_int) };
        #[cfg(not(target_os = "macos"))]
        let r = unsafe { libc::initgroups(name.as_ptr(), gid.unwrap_or(u.gid)) };
        if r != 0 {
            // A numeric user without a passwd entry: just clear the list.
            // SAFETY: zero groups, null list is allowed.
            check(unsafe { libc::setgroups(0, std::ptr::null()) }, "setgroups")?;
        }
    } else if gid.is_some() && crate::effective_uid() == 0 {
        // SAFETY: as above.
        check(unsafe { libc::setgroups(0, std::ptr::null()) }, "setgroups")?;
    }
    if let Some(g) = gid {
        // SAFETY: plain syscall.
        check(unsafe { libc::setgid(g) }, "setgid")?;
        // SAFETY: plain syscalls with no preconditions.
        if unsafe { libc::getgid() } != g || unsafe { libc::getegid() } != g {
            return Err(io::Error::other("privilege drop ineffective: group id did not change"));
        }
    }
    // After the groups: who is in them stands outside of the new root. Before the user: it takes root.
    if let Some(dir) = &d.chroot {
        chroot(dir)?;
    }
    if let Some(u) = &d.user {
        let was_root = crate::effective_uid() == 0;
        if was_root && u.uid != 0 {
            d.keep.hold()?;
        }
        // SAFETY: plain syscall.
        let changed = check(unsafe { libc::setuid(u.uid) }, "setuid");
        #[cfg(target_os = "linux")]
        if changed.is_err() && was_root && u.uid != 0 && d.keep != Rights::default() {
            // SAFETY: this option takes a number.
            unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0 as libc::c_ulong) };
        }
        changed?;
        if was_root && u.uid != 0 {
            d.keep.take()?;
        }
        // SAFETY: plain syscalls with no preconditions.
        if unsafe { libc::getuid() } != u.uid || unsafe { libc::geteuid() } != u.uid {
            return Err(io::Error::other("privilege drop ineffective: user id did not change"));
        }
        if u.uid != 0 {
            // Regaining root must fail now; if it works, the drop was ineffective.
            // SAFETY: plain syscall; on (unexpected) success we abort below.
            if unsafe { libc::setuid(0) } == 0 {
                return Err(io::Error::other("privilege drop ineffective: setuid(0) succeeded"));
            }
        }
    }
    Ok(())
}

fn chroot(dir: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(dir.as_os_str().as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: valid C string.
    check(unsafe { libc::chroot(c.as_ptr()) }, "chroot")?;
    // SAFETY: static C string.
    check(unsafe { libc::chdir(c"/".as_ptr()) }, "chdir")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_gets_as_much_room_as_it_needs() {
        let mut asked = Vec::new();
        let needs = |bytes: usize, asked: &mut Vec<usize>| {
            entry(|room| {
                asked.push(room.len());
                if room.len() < bytes { Err(libc::ERANGE) } else { Ok(Some(room.len())) }
            })
        };
        assert_eq!(needs(100, &mut asked), Ok(Some(ROOM)));
        assert_eq!(needs(1 << 20, &mut asked), Ok(Some(1 << 20)));
        assert_eq!(asked, [ROOM, ROOM, ROOM * 4, ROOM * 16, ROOM * 64]);
        // One that is never content does not get all of the memory.
        asked.clear();
        assert_eq!(needs(usize::MAX, &mut asked), Err(libc::ERANGE));
        assert_eq!(asked.last(), Some(&MOST_ROOM));
    }

    #[test]
    fn a_call_that_is_interrupted_is_made_again_and_an_error_is_told() {
        let mut left = 3;
        let done = entry(|_| {
            left -= 1;
            if left > 0 { Err(libc::EINTR) } else { Ok(Some(7)) }
        });
        assert_eq!(done, Ok(Some(7)));
        assert_eq!(entry::<()>(|_| Err(libc::EIO)), Err(libc::EIO));
        assert_eq!(unknown("group", "web", Some(libc::ENOENT)).to_string(), "no such group: web");
        assert!(unknown("group", "web", Some(libc::EIO)).to_string().starts_with("cannot look up the group web: "));
    }
}
