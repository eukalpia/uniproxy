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
    if let Some(dir) = &d.chroot {
        chroot(dir)?;
    }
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
    }
    if let Some(g) = gid {
        // SAFETY: plain syscall.
        check(unsafe { libc::setgid(g) }, "setgid")?;
    }
    if let Some(u) = &d.user {
        // SAFETY: plain syscall.
        check(unsafe { libc::setuid(u.uid) }, "setuid")?;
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
