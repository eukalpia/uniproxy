//! Sending on a stream, from one place in memory or from several.

use std::io::{self, IoSlice};
use std::os::fd::RawFd;

use crate::sys::{uninterrupted, would_block};

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
// macOS has no MSG_NOSIGNAL; sockets carry SO_NOSIGPIPE instead.
#[cfg(target_os = "macos")]
const FLAGS: libc::c_int = 0;

/// The kernel refuses more parts than this in one call (`IOV_MAX` of every system here).
const MOST_PARTS: usize = 1024;

/// How much was sent, `None` if nothing can be sent now; and whether the socket takes more.
pub(crate) type Sent = (io::Result<Option<usize>>, bool);

/// Sends `data` or a part of it.
pub(crate) fn send(fd: RawFd, data: &[u8]) -> Sent {
    if data.is_empty() {
        return (Ok(Some(0)), true);
    }
    sent(send_with(fd, data, 0), data.len())
}

/// Sends `data` or a part of it, without `MSG_MORE`, returning the kernel result directly.
pub(crate) fn send_now(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    send_with(fd, data, 0)
}

/// Sends `data`, or a part of it, which something else follows at once: the system may wait for
/// that and fill the packet.
pub(crate) fn send_before_more(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    const MORE: libc::c_int = libc::MSG_MORE;
    #[cfg(not(target_os = "linux"))]
    const MORE: libc::c_int = 0;
    send_with(fd, data, MORE)
}

fn send_with(fd: RawFd, data: &[u8], flags: libc::c_int) -> io::Result<usize> {
    // SAFETY: `data` is a valid readable region of `data.len()` bytes.
    uninterrupted(|| unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), FLAGS | flags) })
}

/// Sends `parts` one after another, or the first part of all that.
pub(crate) fn send_parts(fd: RawFd, parts: &[IoSlice<'_>]) -> Sent {
    let parts = &parts[..parts.len().min(MOST_PARTS)];
    if let [one] = parts {
        return send(fd, one);
    }
    let len = parts.iter().map(|p| p.len()).sum();
    if len == 0 {
        return (Ok(Some(0)), true);
    }
    // SAFETY: `msghdr` is a plain C structure for which all zeroes mean "nothing given".
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    // `IoSlice` is guaranteed to have the layout of `iovec`; sendmsg only reads through it.
    msg.msg_iov = parts.as_ptr().cast_mut().cast();
    msg.msg_iovlen = parts.len() as _;
    // SAFETY: `msg` names `parts.len()` valid readable regions, which outlive the call.
    sent(uninterrupted(|| unsafe { libc::sendmsg(fd, &msg, FLAGS) }), len)
}

fn sent(r: io::Result<usize>, all: usize) -> Sent {
    match r {
        Ok(n) => (Ok(Some(n)), n == all),
        // In progress: TCP fast open without a cookie from this server yet. The connection is
        // being opened, and the data goes after that.
        Err(e) if would_block(&e) || e.raw_os_error() == Some(libc::EINPROGRESS) => (Ok(None), false),
        Err(e) => (Err(e), true),
    }
}
