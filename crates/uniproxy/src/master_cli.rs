//! The command socket of the master (`-S`, as with HAProxy): `show proc`, `reload`, `hard-reload`, and
//! `@1 <command>` for a worker.
//!
//! The master must go on whatever happens here, so the two have as little in common as can be:
//!
//! - All that talks to somebody is on threads of its own, one for each connection, [`MOST`] at once. What
//!   goes wrong there ends that thread. What a connection keeps, and how long it may be silent, is bounded.
//! - The master writes down what there is to know on a [`Board`] with `try_lock`: if somebody is reading it at that
//!   moment, it does so in the next round. It never waits for this side, and never reads a client.
//! - A `reload` is what SIGHUP is, an order that the master finds in its next round.
//! - A command for a worker goes to the worker, on a connection that it gets through a [`line`]: the master's loop
//!   has no part in it.
//!
//! Without `-S` nothing of this is there.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use uniproxy_admin::Level;
use uniproxy_addr::Addr;
use uniproxy_config::model::{Address, ListenOptions};
use uniproxy_config::value::parse_address;
use uniproxy_io::ferry::Ferry;
use uniproxy_io::inherit::{self, Place};
use uniproxy_io::unix::SocketFile;
use uniproxy_rt::note;

use crate::sockopts;

pub(crate) mod line;
mod session;

/// Connections at once. The next ones wait in the queue of the socket.
const MOST: usize = 16;

/// Where the socket is and who may do what there: the value of `-S`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    address: Address,
    opts: ListenOptions,
    level: Level,
}

impl Spec {
    /// `/run/master.sock,mode,660,group,ops,level,operator`: an address, and options of HAProxy's `bind`.
    pub(crate) fn parse(text: &str) -> Result<Spec, String> {
        let mut words = text.split(',');
        let address = address(words.next().unwrap_or_default())?;
        let (mut opts, mut level) = (ListenOptions { mode: Some(0o600), ..ListenOptions::default() }, Level::Admin);
        while let Some(key) = words.next() {
            let value = words.next().filter(|v| !v.is_empty()).ok_or(format!("-S: {key} needs a value"))?;
            match key {
                "mode" => opts.mode = Some(u32::from_str_radix(value, 8).ok().filter(|m| *m <= 0o777).ok_or(format!("-S: bad mode {value}"))?),
                "user" | "uid" => opts.user = Some(value.into()),
                "group" | "gid" => opts.group = Some(value.into()),
                "level" => level = Level::parse(value).ok_or(format!("-S: level is user, operator or admin, not {value}"))?,
                _ => return Err(format!("-S: unknown option {key} (mode, user, uid, group, gid, level)")),
            }
        }
        Ok(Spec { address, opts, level })
    }
}

/// An address in the spelling of the configuration, or in HAProxy's.
fn address(text: &str) -> Result<Address, String> {
    let spelled = match text.split_once('@') {
        Some(("unix", path)) => format!("unix:{path}"),
        Some(("ipv4" | "ipv6", addr)) => addr.into(),
        _ if text.starts_with('/') => format!("unix:{text}"),
        _ => text.into(),
    };
    let address = parse_address(&spelled).map_err(|_| format!("-S: bad address {text}: /run/uniproxy-master.sock, or 127.0.0.1:9999"))?;
    let is_here = match &address {
        Address::Unix(_) => true,
        Address::Ip(a) => a.ip().to_canonical().is_loopback(),
        Address::Any { .. } | Address::Name { .. } => false,
    };
    if !is_here {
        return Err(format!("-S {text}: whoever reaches this socket reloads the proxy and commands its workers, and it asks for no password: use a unix socket or 127.0.0.1, and ssh from other machines"));
    }
    Ok(address)
}

/// What the master has written down.
#[derive(Default)]
struct Board(Mutex<Seen>);

#[derive(Clone, Default)]
struct Seen {
    procs: Vec<Proc>,
    reloads: u32,
    /// Those that failed since the last one that did not.
    failed: u32,
    last: Outcome,
}

/// A worker.
#[derive(Clone)]
pub(crate) struct Proc {
    pub pid: u32,
    /// How many reloads it has seen.
    pub reloads: u32,
    pub since: Instant,
    pub line: Option<Arc<Ferry>>,
}

/// What has become of a start or a reload.
#[derive(Clone, Default)]
struct Outcome {
    /// See [`BEGUN`].
    number: u64,
    is_good: bool,
    log: Arc<str>,
}

/// The reloads that have begun. One that is asked for now reads the configuration as it is now, or later, if its
/// number is higher than this.
static BEGUN: AtomicU64 = AtomicU64::new(0);

/// How long this process has run, as far as anybody here knows.
fn age() -> Duration {
    static SINCE: OnceLock<Instant> = OnceLock::new();
    SINCE.get_or_init(Instant::now).elapsed()
}

impl Board {
    fn read(&self) -> Seen {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// `false`: somebody is reading it.
    fn write(&self, seen: &Seen) -> bool {
        match self.0.try_lock() {
            Ok(mut old) => old.clone_from(seen),
            Err(TryLockError::Poisoned(old)) => old.into_inner().clone_from(seen),
            Err(TryLockError::WouldBlock) => return false,
        }
        true
    }
}

/// The master's side. Without `-S` it does nothing.
#[derive(Default)]
pub(crate) struct Desk(Option<Open>);

struct Open {
    _file: Option<SocketFile>,
    board: Arc<Board>,
    seen: Seen,
    is_news: bool,
}

impl Desk {
    /// Opens the socket. Nobody is answered before [`Desk::serve`].
    pub(crate) fn open(spec: Option<&Spec>) -> Result<(Desk, Option<Counter>), String> {
        let Some(spec) = spec else { return Ok((Desk::default(), None)) };
        age();
        let (addr, opts) = sockopts::listener(&spec.address, &spec.opts).map_err(|e| format!("-S: {e}"))?;
        let why = |e: std::io::Error| format!("-S: {}", sockopts::listen_error(addr, &e));
        let sock = inherit::open(Place::Stream(addr), 1, &opts).map_err(why)?.pop().ok_or("-S: no socket")?;
        let file = SocketFile::of(addr);
        let fd = sock.as_fd().try_clone_to_owned().map_err(why)?;
        let door = if addr.unix().is_some() { Door::Unix(fd.into()) } else { Door::Tcp(fd.into()) };
        door.waits().map_err(why)?;
        if spec.opts.mode.is_some_and(|m| m & 0o007 != 0) || addr.unix().is_none() {
            note!("warning: every user of this machine may give commands to the master on {addr}");
        }
        let board = Arc::new(Board::default());
        let counter = Counter { door, addr, level: spec.level, board: board.clone() };
        Ok((Desk(Some(Open { _file: file, board, seen: Seen::default(), is_news: false })), Some(counter)))
    }

    pub(crate) fn is_open(&self) -> bool {
        self.0.is_some()
    }

    /// A reload begins: what is said from now on belongs to it.
    pub(crate) fn begins(&self) {
        if self.is_open() {
            BEGUN.fetch_add(1, SeqCst);
            note::begin_startup();
        }
    }

    /// The start, or the reload that has begun last, is over. `said`: by the worker.
    pub(crate) fn ends(&mut self, is_good: bool, said: &str) {
        let Some(open) = &mut self.0 else { return };
        let number = BEGUN.load(SeqCst);
        if number > 0 {
            open.seen.reloads += 1;
        }
        open.seen.failed = if is_good { 0 } else { open.seen.failed + 1 };
        open.seen.last = Outcome { number, is_good, log: format!("{}{said}", note::startup_logs()).into() };
        open.is_news = true;
    }

    /// In every round of the master: these are the workers, the one that serves first.
    pub(crate) fn shows(&mut self, procs: impl Iterator<Item = Proc>) {
        let Some(open) = &mut self.0 else { return };
        let procs: Vec<Proc> = procs.collect();
        let same = |(a, b): (&Proc, &Proc)| (a.pid, a.reloads) == (b.pid, b.reloads);
        if procs.len() != open.seen.procs.len() || !procs.iter().zip(&open.seen.procs).all(same) {
            open.seen.procs = procs;
            open.is_news = true;
        }
        if open.is_news {
            open.is_news = !open.board.write(&open.seen);
        }
    }
}

enum Door {
    Unix(UnixListener),
    Tcp(TcpListener),
}

impl Door {
    fn waits(&self) -> std::io::Result<()> {
        match self {
            Door::Unix(l) => l.set_nonblocking(false),
            Door::Tcp(l) => l.set_nonblocking(false),
        }
    }

    fn accept(&self) -> std::io::Result<UnixStream> {
        match self {
            Door::Unix(l) => l.accept().map(|(s, _)| s),
            // (What is done with it from here on is the same for both kinds of sockets.)
            Door::Tcp(l) => l.accept().map(|(s, _)| OwnedFd::from(s).into()),
        }
    }
}

/// Who answers the clients.
pub(crate) struct Counter {
    door: Door,
    addr: Addr,
    level: Level,
    board: Arc<Board>,
}

/// One of the [`MOST`] places, until it is dropped.
struct Seat(Arc<AtomicUsize>);

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Counter {
    /// Begins to answer. The master goes on without if there is no thread to be had.
    pub(crate) fn serve(self) {
        let (addr, level) = (self.addr, self.level);
        match std::thread::Builder::new().name("uniproxy-master-cli".into()).spawn(move || self.run()) {
            Ok(_) => note!("commands for the master {addr} (level {})", level.as_str()),
            Err(e) => note!("-S {addr}: nobody will answer: {e}"),
        }
    }

    fn run(self) {
        const AGAIN: Duration = Duration::from_millis(20);
        let taken = Arc::new(AtomicUsize::new(0));
        loop {
            while taken.load(SeqCst) >= MOST {
                std::thread::sleep(AGAIN);
            }
            let Ok(client) = self.door.accept() else {
                // No descriptors are left, or the client has gone.
                std::thread::sleep(AGAIN);
                continue;
            };
            taken.fetch_add(1, SeqCst);
            let seat = Seat(taken.clone());
            let (board, level, addr) = (self.board.clone(), self.level, self.addr);
            let serve = move || {
                let _seat = seat;
                session::Session::new(client, board, level, addr).serve();
            };
            // (Without a thread the connection is closed.)
            let _ = std::thread::Builder::new().name("uniproxy-master-cli".into()).spawn(serve);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_named_as_with_haproxy() {
        let spec = Spec::parse("/run/m.sock,uid,1000,gid,1001,mode,660,level,user").unwrap();
        assert_eq!((spec.address.to_string().as_str(), spec.level), ("unix:/run/m.sock", Level::User));
        assert_eq!((spec.opts.user.as_deref(), spec.opts.group.as_deref(), spec.opts.mode), (Some("1000"), Some("1001"), Some(0o660)));
        for same in ["unix@/run/m.sock", "unix:/run/m.sock", "/run/m.sock"] {
            let spec = Spec::parse(same).unwrap();
            assert_eq!((spec.address.to_string().as_str(), spec.level, spec.opts.mode), ("unix:/run/m.sock", Level::Admin, Some(0o600)));
        }
        assert!(Spec::parse("127.0.0.1:9999").is_ok() && Spec::parse("ipv6@[::1]:9999,level,operator").is_ok());
        for (bad, why) in [
            ("", "bad address"),
            (":9999", "no password"),
            ("10.0.0.1:9999", "no password"),
            ("/m,mode,abc", "bad mode"),
            ("/m,mode,7777", "bad mode"),
            ("/m,level,root", "level is user, operator or admin"),
            ("/m,mode", "mode needs a value"),
            ("/m,ssl,x", "unknown option ssl"),
        ] {
            let e = Spec::parse(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// The master must never wait for a client's thread.
    #[test]
    fn the_board_is_written_later_when_somebody_reads_it() {
        let board = Arc::new(Board::default());
        let mut desk = Desk(Some(Open { _file: None, board: board.clone(), seen: Seen::default(), is_news: false }));
        let worker = |pid| Proc { pid, reloads: 0, since: Instant::now(), line: None };
        {
            let _reading = board.0.lock().unwrap();
            desk.shows([worker(1)].into_iter());
            desk.shows([worker(1), worker(2)].into_iter());
        }
        assert!(board.read().procs.is_empty());
        desk.shows([worker(1), worker(2)].into_iter());
        assert_eq!(board.read().procs.iter().map(|p| p.pid).collect::<Vec<_>>(), [1, 2]);
        // A thread that died while it was reading is no reason either.
        let of_thread = board.clone();
        let died = std::thread::spawn(move || {
            let _reading = of_thread.0.lock().unwrap();
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(died.join().is_err());
        desk.shows([worker(3)].into_iter());
        assert_eq!(board.read().procs[0].pid, 3);
    }
}
