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

/// Looks up a user by name, or by number (`"1000"`).
pub fn lookup_user(name: &str) -> io::Result<Account> {
    let c = cstr(name)?;
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid out-parameter; `buf` outlives the call and the
    // pointers it fills in are only read before `buf` is dropped.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid C string, out-parameter, buffer and its length.
    let r = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut out) };
    if r == 0 && !out.is_null() {
        // SAFETY: on success pw_name points into `buf`, NUL-terminated.
        let n = unsafe { CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned();
        return Ok(Account { uid: pw.pw_uid, gid: pw.pw_gid, name: n });
    }
    match name.parse::<u32>() {
        Ok(uid) => Ok(Account { uid, gid: uid, name: name.to_string() }),
        Err(_) => Err(io::Error::new(io::ErrorKind::NotFound, format!("no such user: {name}"))),
    }
}

/// Looks up a group by name, or by number.
pub fn lookup_group(name: &str) -> io::Result<u32> {
    let c = cstr(name)?;
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: as in `lookup_user`.
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: valid C string, out-parameter, buffer and its length.
    let r = unsafe { libc::getgrnam_r(c.as_ptr(), &mut gr, buf.as_mut_ptr().cast(), buf.len(), &mut out) };
    if r == 0 && !out.is_null() {
        return Ok(gr.gr_gid);
    }
    name.parse::<u32>().map_err(|_| io::Error::new(io::ErrorKind::NotFound, format!("no such group: {name}")))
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
