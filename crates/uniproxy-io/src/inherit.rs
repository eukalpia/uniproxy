//! Listening sockets handed from the supervisor (master) process to its workers, so that a
//! worker restart or a reload never closes a listening socket: connections that arrive in
//! between wait in the kernel's accept queue instead of being refused or reset.
//!
//! The master opens the sockets, makes them inheritable and passes
//! `UNIPROXY_LISTEN_FDS=<addr>=<fd>:<fd>,udp:<addr>=<fd>` to the worker; the worker takes them by
//! address with [`take`] and [`take_udp`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Mutex;

use uniproxy_addr::Addr;

use crate::sock::{self, ListenOpts, Sock};

/// The environment variable that carries the inherited listeners.
pub const ENV: &str = "UNIPROXY_LISTEN_FDS";
/// The environment variable that carries the readiness pipe's write end.
pub const READY_ENV: &str = "UNIPROXY_READY_FD";

/// Where a socket takes what comes. The same port may be open for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Place {
    /// Connections.
    Stream(Addr),
    /// Datagrams.
    Udp(SocketAddr),
}

impl Place {
    /// The place of `s`.
    fn of(s: &Sock) -> Option<Place> {
        let addr = sock::bound_to(s)?;
        if sock::is_datagram(s) { addr.inet().map(Place::Udp) } else { Some(Place::Stream(addr)) }
    }

    fn parse(text: &str) -> Option<Place> {
        match text.strip_prefix("udp:") {
            Some(addr) => addr.parse().ok().map(Place::Udp),
            None => text.parse().ok().map(Place::Stream),
        }
    }
}

/// `10.0.0.1:80`, `unix:/run/app.sock`, `udp:10.0.0.1:514`
impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Stream(addr) => addr.fmt(f),
            Place::Udp(addr) => write!(f, "udp:{addr}"),
        }
    }
}

/// Opens the sockets of `place` without close-on-exec, so a child inherits them.
pub fn open_inheritable(place: Place, count: usize, opts: &ListenOpts) -> io::Result<Vec<Sock>> {
    let socks = match place {
        Place::Stream(addr) => sock::open(addr, count, opts)?,
        Place::Udp(addr) => sock::udp_open(addr, count, opts)?,
    };
    for s in &socks {
        set_cloexec(s.as_raw_fd(), false)?;
    }
    Ok(socks)
}

pub(crate) fn set_cloexec(fd: RawFd, on: bool) -> io::Result<()> {
    // SAFETY: fcntl on an fd we own; F_GETFD/F_SETFD only read/write its flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new = if on { flags | libc::FD_CLOEXEC } else { flags & !libc::FD_CLOEXEC };
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, new) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The value of [`ENV`] for `listeners`.
pub fn encode(listeners: &[(Place, Vec<RawFd>)]) -> String {
    listeners
        .iter()
        .map(|(place, fds)| format!("{place}={}", fds.iter().map(i32::to_string).collect::<Vec<_>>().join(":")))
        .collect::<Vec<_>>()
        .join(",")
}

static INHERITED: Mutex<Option<HashMap<Place, Vec<Sock>>>> = Mutex::new(None);

fn inherited() -> std::sync::MutexGuard<'static, Option<HashMap<Place, Vec<Sock>>>> {
    let mut g = INHERITED.lock().unwrap_or_else(|p| p.into_inner());
    if g.is_none() {
        let (mut map, mut seen) = (HashMap::new(), HashSet::new());
        if let Ok(v) = std::env::var(ENV) {
            for item in v.split(',').filter(|s| !s.is_empty()) {
                let Some((place, fds)) = item.rsplit_once('=') else { continue };
                let Some(place) = Place::parse(place) else { continue };
                let mut socks = Vec::new();
                // (0 to 2 are never listeners, and no number belongs to two sockets.)
                for fd in fds.split(':').filter_map(|f| f.parse::<RawFd>().ok()).filter(|fd| *fd > 2 && seen.insert(*fd)) {
                    // Valid only if the fd really is a socket of `place` (never trust
                    // the environment blindly: a stale variable must not adopt a random fd).
                    // SAFETY: we take ownership only after checking it is a socket of that kind
                    // on that address; nothing else in the process uses inherited fds.
                    let s = unsafe { Sock::from_raw(fd) };
                    if Place::of(&s) == Some(place) {
                        let _ = set_cloexec(fd, true);
                        socks.push(s);
                    } else {
                        std::mem::forget(s);
                    }
                }
                map.insert(place, socks);
            }
        }
        *g = Some(map);
    }
    g
}

/// The inherited listening sockets for `addr`, if the master passed any.
pub fn take(addr: Addr) -> Option<Vec<Sock>> {
    take_from(Place::Stream(addr))
}

/// The inherited UDP sockets for `addr`, if the master passed any.
pub fn take_udp(addr: SocketAddr) -> Option<Vec<Sock>> {
    take_from(Place::Udp(addr))
}

fn take_from(place: Place) -> Option<Vec<Sock>> {
    inherited().as_mut()?.remove(&place).filter(|v| !v.is_empty())
}

/// Tells the master this worker is serving (writes to the inherited readiness pipe).
pub fn signal_ready() {
    let Some(fd) = std::env::var(READY_ENV).ok().and_then(|v| v.parse::<RawFd>().ok()) else { return };
    // SAFETY: writes one byte from a static buffer to the pipe fd we were given.
    unsafe {
        let _ = libc::write(fd, b"1".as_ptr().cast(), 1);
    }
    // The pipe stays open: it is the link to the master (see `link`).
    if crate::link::keep(fd).is_err() {
        // SAFETY: closing the fd we were given, which we no longer use.
        unsafe {
            libc::close(fd);
        }
    }
}

/// A pipe for readiness: (read end, write end); the write end is inheritable.
pub fn ready_pipe() -> io::Result<(std::fs::File, RawFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: valid out array of two fds.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    set_cloexec(fds[0], true)?;
    use std::os::fd::FromRawFd;
    // SAFETY: fds[0] is the pipe's read end we just created and own.
    let read = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    Ok((read, fds[1]))
}

/// Closes a raw fd (the master's copy of a readiness pipe's write end).
pub fn close(fd: RawFd) {
    // SAFETY: closing an fd this process owns and no longer uses.
    unsafe {
        libc::close(fd);
    }
}

/// The parent process id (a worker whose master died sees 1 or a subreaper).
pub fn parent_pid() -> u32 {
    // SAFETY: getppid has no preconditions.
    unsafe { libc::getppid() as u32 }
}

/// Sends `sig` to process `pid`.
pub fn kill(pid: u32, sig: i32) -> io::Result<()> {
    // SAFETY: plain syscall.
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
