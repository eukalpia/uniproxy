//! Listening sockets handed from the supervisor (master) process to its workers, so that a
//! worker restart or a reload never closes a listening socket: connections that arrive in
//! between wait in the kernel's accept queue instead of being refused or reset.
//!
//! The master opens the sockets, starts the worker with those that are for it ([`spawn_with`]) and passes
//! `UNIPROXY_LISTEN_FDS=<addr>=<fd>:<fd>,udp:<addr>=<fd>` to it; the worker takes them by
//! address with [`take`] and [`take_udp`].

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::{Mutex, PoisonError};

use uniproxy_addr::{Addr, Kind, MOST};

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
    /// Whether `s` is bound here.
    fn has(self, s: &Sock) -> bool {
        match (self, sock::bound_as(s)) {
            (Place::Udp(here), Some(Addr::Ip(addr))) => here == addr && sock::is_datagram(s),
            (Place::Stream(here), Some(addr)) => is_same(here, addr) && !sock::is_datagram(s),
            _ => false,
        }
    }

    fn parse(text: &str) -> Option<Place> {
        match text.strip_prefix("udp:") {
            Some(addr) => addr.parse().ok().map(Place::Udp),
            None => text.parse().ok().map(Place::Stream),
        }
    }
}

/// (A name of the longest kind leaves no room for the padding: with it and without it, it is one address.)
fn is_same(a: Addr, b: Addr) -> bool {
    let no_file = |a: Addr| a.unix().filter(|a| a.kind() != Kind::File && a.name().len() == MOST);
    a == b || no_file(a).zip(no_file(b)).is_some_and(|(a, b)| a.name() == b.name())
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

/// Opens the sockets of `place`. Like all that is open here they are for this process alone, until
/// [`spawn_with`] gives them to another one.
pub fn open(place: Place, count: usize, opts: &ListenOpts) -> io::Result<Vec<Sock>> {
    match place {
        Place::Stream(addr) => sock::open(addr, count, opts),
        Place::Udp(addr) => sock::udp_open(addr, count, opts),
    }
}

/// Starts `command` as a process that has `fds` open too, under the same numbers, and nothing else of what
/// this one has open: a socket that a process has without knowing of it is served by nobody. The
/// marks are taken off in the new process alone, so no other one that is started meanwhile gets them.
pub fn spawn_with(command: &mut Command, fds: Vec<RawFd>) -> io::Result<Child> {
    let give = move || fds.iter().try_for_each(|fd| set_cloexec(*fd, false));
    // SAFETY: between fork and exec only `fcntl` is called, on numbers that were gathered before; nothing is
    // allocated or locked there. (`last_os_error` only reads `errno`.)
    unsafe { command.pre_exec(give) };
    command.spawn()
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

/// Takes `fd` for this process, if it was open at its start, nobody here has taken it yet, and `is_it` says that it
/// is what is meant. All that is opened here has the mark that it closes with `exec`; what has come through one
/// has not, until it is taken. (0 to 2 are not passed on.)
pub(crate) fn claim(fd: RawFd, is_it: impl FnOnce(BorrowedFd<'_>) -> bool) -> Option<OwnedFd> {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: F_GETFD reads the flags of the number, or says that nothing is open there.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd <= 2 || flags < 0 || flags & libc::FD_CLOEXEC != 0 {
        return None;
    }
    // SAFETY: it is open, and stays so: nobody here has it, so nobody closes it.
    if !is_it(unsafe { BorrowedFd::borrow_raw(fd) }) || set_cloexec(fd, true).is_err() {
        return None;
    }
    // SAFETY: nobody else here has it, and with its mark nobody will get it again.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Has a descriptor of this process look as if it had been open at its start, for tests.
#[doc(hidden)]
pub fn as_if_inherited(fd: RawFd) -> io::Result<()> {
    set_cloexec(fd, false)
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

fn is_open_fd(fd: RawFd) -> bool {
    // SAFETY: `fcntl(F_GETFD)` queries descriptor validity without mutating anything.
    fd > 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

fn is_pipe_fd(fd: RawFd) -> bool {
    if fd <= 2 {
        return false;
    }
    // SAFETY: `libc::stat` is a plain C struct; zeroed bytes are valid before `fstat` writes it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` checks whether `fd` is open and what file type it is; `st` is writable.
    unsafe { libc::fstat(fd, &raw mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO }
}

fn parse_inherited(raw: &str) -> HashMap<Place, Vec<Sock>> {
    let (mut map, mut seen) = (HashMap::<Place, Vec<Sock>>::new(), HashSet::new());
    for item in raw.split(',').filter(|s| !s.is_empty()) {
        let Some((place, fds)) = item.rsplit_once('=') else { continue };
        let Some(place) = Place::parse(place) else { continue };
        let mut socks = Vec::new();
        // (0 to 2 are never listeners, closed fds are ignored, and no number belongs to two sockets.)
        for fd in fds.split(':').filter_map(|f| f.parse::<RawFd>().ok()) {
            if !is_open_fd(fd) || seen.contains(&fd) {
                continue;
            }
            // Valid only if the fd really is a socket of `place` (never trust
            // the environment blindly: a stale variable must not adopt a random fd).
            // SAFETY: `is_open_fd` confirmed `fd > 2` is open; we take ownership only after
            // checking it is a socket of that kind on that address, forgetting it otherwise.
            let s = unsafe { Sock::from_raw(fd) };
            if place.has(&s) {
                seen.insert(fd);
                let _ = set_cloexec(fd, true);
                socks.push(s);
            } else {
                std::mem::forget(s);
            }
        }
        if !socks.is_empty() {
            map.entry(place).or_default().extend(socks);
        }
    }
    map
}

fn inherited() -> std::sync::MutexGuard<'static, Option<HashMap<Place, Vec<Sock>>>> {
    let mut g = INHERITED.lock().unwrap_or_else(|p| p.into_inner());
    if g.is_none() {
        let map = std::env::var(ENV).map_or_else(|_| HashMap::new(), |v| parse_inherited(&v));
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

fn validated_ready_fd(raw: Option<&str>) -> Option<RawFd> {
    let fd = raw?.parse::<RawFd>().ok()?;
    is_pipe_fd(fd).then_some(fd)
}

/// Tells the master this worker is serving (writes to the inherited readiness pipe).
pub fn signal_ready() {
    let Some(fd) = validated_ready_fd(std::env::var(READY_ENV).ok().as_deref()) else { return };
    // SAFETY: `validated_ready_fd` verified `fd > 2` is an open pipe; writes one byte from a static buffer.
    unsafe {
        let _ = libc::write(fd, b"1".as_ptr().cast(), 1);
    }
    // The pipe stays open: it is the link to the master (see `link`).
    if crate::link::keep(fd).is_err() {
        // SAFETY: closing the pipe fd we were given, which we no longer use.
        unsafe {
            libc::close(fd);
        }
    }
}

/// A pipe for readiness: (read end, write end). The write end is for the worker.
pub fn ready_pipe() -> io::Result<(std::fs::File, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: valid out array of two fds.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both ends are new, and nobody else has them.
    let (read, write) = unsafe { (std::fs::File::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    fds.iter().try_for_each(|fd| set_cloexec(*fd, true))?;
    Ok((read, write))
}

/// The parent process id (a worker whose master died sees 1 or a subreaper).
pub fn parent_pid() -> u32 {
    // SAFETY: getppid has no preconditions.
    unsafe { libc::getppid() as u32 }
}

/// Whether the child `pid` has ended, or is none of this process. Whoever waits for it still gets its
/// status.
pub fn has_ended(pid: u32) -> bool {
    // SAFETY: a structure of numbers and pointers that nobody follows, for which zero is valid.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is writable; the flags say to leave the child as it is, and not to wait.
    let r = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
    // SAFETY: the system has filled `info`, with zero if the child is still there.
    r != 0 || unsafe { info.si_pid() } != 0
}

/// Sends `sig` to process `pid`.
pub fn kill(pid: u32, sig: i32) -> io::Result<()> {
    // SAFETY: plain syscall.
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, IntoRawFd};

    #[test]
    fn ready_fd_rejects_stdio_negative_closed_and_non_pipe_descriptors() {
        for bad in [None, Some(""), Some("-1"), Some("0"), Some("1"), Some("2"), Some("999999")] {
            assert_eq!(validated_ready_fd(bad), None, "{bad:?}");
        }
        // A regular file descriptor is not a readiness pipe.
        let file = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(validated_ready_fd(Some(&file.as_raw_fd().to_string())), None);
        // A real pipe write end is accepted.
        let (_read, write) = ready_pipe().unwrap();
        let wfd = write.as_raw_fd();
        assert_eq!(validated_ready_fd(Some(&wfd.to_string())), Some(wfd));
    }

    #[test]
    fn parse_inherited_ignores_bad_duplicate_and_non_matching_fds_and_merges_places() {
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = l1.local_addr().unwrap();
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = l2.local_addr().unwrap();
        let (_read, write) = ready_pipe().unwrap();
        let wfd = write.as_raw_fd();

        // Duplicate entries, stdio fds, closed fds, wrong-type pipe fd, and duplicate place names.
        let fd1 = l1.into_raw_fd();
        let fd2 = l2.into_raw_fd();
        let raw = format!(
            "{addr1}=0:1:2:-1:999999:{wfd}:{fd1}:{fd1},{addr1}={fd2},{addr2}={fd2}"
        );
        let mut adopted = parse_inherited(&raw);
        let got1 = adopted.remove(&Place::Stream(addr1.into())).unwrap_or_default();
        assert_eq!(got1.len(), 1);
        assert_eq!(got1[0].as_raw_fd(), fd1);
        // Because `fd2` was bound to `addr2`, it must NOT be adopted under `addr1`, and IS adopted under `addr2`.
        assert!(is_open_fd(wfd), "pipe fd must not have been closed");
        let got2 = adopted.remove(&Place::Stream(addr2.into())).unwrap_or_default();
        assert_eq!(got2.len(), 1);
        assert_eq!(got2[0].as_raw_fd(), fd2);
    }

    /// A socket that a worker does not know again stays with the master, and nobody serves it.
    fn is_known_again(place: Place, opts: &ListenOpts) {
        let socks = open(place, 2, opts).unwrap_or_else(|e| panic!("{place}: {e}"));
        // A port has been found for port 0.
        let with_port = |addr: SocketAddr| SocketAddr::new(addr.ip(), sock::local_addr(&socks[0]).unwrap().port());
        let place = match place {
            Place::Udp(addr) => Place::Udp(with_port(addr)),
            Place::Stream(Addr::Ip(addr)) => Place::Stream(with_port(addr).into()),
            of_a_name => of_a_name,
        };
        let fds: Vec<RawFd> = socks.into_iter().map(|s| std::mem::ManuallyDrop::new(s).as_raw_fd()).collect();
        let mut adopted = parse_inherited(&encode(&[(place, fds.clone())]));
        let got = adopted.remove(&place).unwrap_or_default();
        assert_eq!(got.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>(), fds, "{place}");
    }

    #[test]
    fn a_worker_knows_every_kind_of_address_again() {
        let both = ListenOpts { v6only: Some(false), ..ListenOpts::default() };
        for text in ["127.0.0.1:0", "[::1]:0", "[::ffff:127.0.0.1]:0", "0.0.0.0:0", "[::]:0"] {
            let addr: SocketAddr = text.parse().unwrap();
            is_known_again(Place::Stream(addr.into()), &both);
            is_known_again(Place::Udp(addr), &both);
        }
        let file = std::env::temp_dir().join(format!("uniproxy-known-{}.sock", std::process::id()));
        is_known_again(Place::parse(&format!("unix:{}", file.display())).unwrap(), &both);
        let _ = std::fs::remove_file(file);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_worker_knows_names_without_a_file_again() {
        for (i, kind) in ["abns", "abnsz"].into_iter().enumerate() {
            for len in [20, MOST - 1, MOST] {
                let name = format!("{kind}:{:x>len$}", format!("uniproxy-{i}-{}", std::process::id()));
                is_known_again(Place::parse(&name).unwrap(), &ListenOpts::default());
            }
        }
    }
}
