//! Socket buffers and the write threshold of the process (`limits.sockets`). They are set once,
//! at start, before any socket is made: a process that sets none of them pays nothing.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::OnceLock;

use crate::sys::setsockopt_int;

/// The settings of one side. `None`: the system's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Buffers {
    pub rcvbuf: Option<u32>,
    pub sndbuf: Option<u32>,
    pub notsent_lowat: Option<u32>,
}

impl Buffers {
    /// Whether the system takes these settings, asked with a socket that is thrown away.
    pub fn check(self) -> io::Result<()> {
        let s = crate::sock::tcp_for(&([127, 0, 0, 1], 0).into())?;
        apply(s.as_raw_fd(), self)
    }
}

static CLIENT: OnceLock<Buffers> = OnceLock::new();
static SERVER: OnceLock<Buffers> = OnceLock::new();

/// Sets the settings of accepted connections (`client`) and of connections to servers (`server`).
/// Only the first call counts; the process reads its configuration once.
pub fn set(client: Buffers, server: Buffers) {
    let _ = CLIENT.set(client);
    let _ = SERVER.set(server);
}

/// Applies the client settings to an accepted socket.
pub fn apply_client(fd: RawFd) -> io::Result<()> {
    apply(fd, CLIENT.get().copied().unwrap_or_default())
}

/// Applies the server settings to a socket made for connect. Call before connect, so the window
/// scale is negotiated with the buffer size in view.
pub fn apply_server(fd: RawFd) -> io::Result<()> {
    apply(fd, SERVER.get().copied().unwrap_or_default())
}

fn apply(fd: RawFd, b: Buffers) -> io::Result<()> {
    if let Some(n) = b.rcvbuf {
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, n as libc::c_int)?;
    }
    if let Some(n) = b.sndbuf {
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, n as libc::c_int)?;
    }
    if let Some(n) = b.notsent_lowat {
        notsent_lowat(fd, n)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn notsent_lowat(fd: RawFd, n: u32) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, n as libc::c_int)
}

#[cfg(not(target_os = "linux"))]
fn notsent_lowat(fd: RawFd, n: u32) -> io::Result<()> {
    let _ = (fd, n);
    Err(crate::sockopt::unsupported("notsent_lowat"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_int(fd: RawFd, opt: libc::c_int) -> i32 {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `v` and `len` are valid for the call and `len` matches `v`.
        let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, opt, (&mut v as *mut libc::c_int).cast(), &mut len) };
        assert_eq!(r, 0);
        v
    }

    #[test]
    fn a_requested_receive_buffer_is_at_least_what_was_asked() {
        let s = crate::sock::tcp_for(&"127.0.0.1:0".parse().unwrap()).unwrap();
        let fd = s.as_raw_fd();
        apply(fd, Buffers { rcvbuf: Some(65_536), sndbuf: Some(65_536), notsent_lowat: None }).unwrap();
        // Linux reports twice the value it was given, for its own bookkeeping.
        assert!(get_int(fd, libc::SO_RCVBUF) >= 65_536);
        assert!(get_int(fd, libc::SO_SNDBUF) >= 65_536);
    }

    #[test]
    fn a_setting_that_the_system_does_not_have_is_found_out_beforehand() {
        Buffers { rcvbuf: Some(65_536), ..Buffers::default() }.check().unwrap();
        let lowat = Buffers { notsent_lowat: Some(16_384), ..Buffers::default() }.check();
        assert_eq!(lowat.is_ok(), cfg!(target_os = "linux"), "{lowat:?}");
    }

    #[test]
    fn nothing_set_changes_nothing() {
        let s = crate::sock::tcp_for(&"127.0.0.1:0".parse().unwrap()).unwrap();
        let fd = s.as_raw_fd();
        let before = get_int(fd, libc::SO_RCVBUF);
        apply(fd, Buffers::default()).unwrap();
        assert_eq!(get_int(fd, libc::SO_RCVBUF), before);
    }
}
