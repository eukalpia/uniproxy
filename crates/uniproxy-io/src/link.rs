//! The link from a worker to its master: the readiness pipe, kept open once the worker serves. The
//! worker says its state when the master asks with SIGUSR1, and unasked which listeners it has closed.
//! A message is a byte for its kind, its length as 8 bytes, little endian, and its text. A worker that
//! is not supervised has no link.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;

/// The bytes before a text.
const HEAD: usize = 1 + 8;
const STATE: u8 = b'S';
const CLOSED: u8 = b'C';

/// The most that is read at once.
const STEP: usize = 64 * 1024;

static WORKER_END: AtomicI32 = AtomicI32::new(-1);

/// Keeps the worker's end of the readiness pipe open, as the link to the master.
pub(crate) fn keep(fd: RawFd) -> io::Result<()> {
    crate::inherit::set_cloexec(fd, true)?;
    WORKER_END.store(fd, Relaxed);
    Ok(())
}

/// The worker's end of the link; `None` for a process without a master.
pub fn worker_end() -> Option<RawFd> {
    let fd = WORKER_END.load(Relaxed);
    (fd >= 0).then_some(fd)
}

/// What a worker says.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    State(Vec<u8>),
    /// Nobody listens there any more.
    Closed(Addr),
}

/// Tells the master, if there is one, that the listener at `addr` is closed for good. The master has
/// its socket too, and as long as it has, the kernel takes connections that nobody will accept.
/// Does not wait.
pub fn closed(addr: Addr) {
    let Some(fd) = worker_end() else { return };
    let tell = move || drop(send(fd, &Said::Closed(addr))); // a master that has gone has no socket
    if std::thread::Builder::new().name("uniproxy-closed".into()).spawn(tell).is_err() {
        tell();
    }
}

/// Sends one message on the worker's end. It waits while the master does not read.
pub fn send(fd: RawFd, said: &Said) -> io::Result<()> {
    /// One message after the other: a long one is written in pieces.
    static TURN: Mutex<()> = Mutex::new(());
    let (kind, text) = match said {
        Said::State(text) => (STATE, text),
        Said::Closed(addr) => (CLOSED, &addr.to_string().into_bytes()),
    };
    let all = [&[kind][..], &(text.len() as u64).to_le_bytes(), text].concat();
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let mut sent = 0;
    while sent < all.len() {
        // SAFETY: writes from a buffer we own into the pipe fd the worker holds open.
        let n = unsafe { libc::write(fd, all[sent..].as_ptr().cast(), all.len() - sent) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        sent += n as usize;
    }
    Ok(())
}

/// Why there is no message.
#[derive(Debug, PartialEq, Eq)]
pub enum Missed {
    /// It has not come in time. It may still come: the next call goes on with it.
    Late,
    /// None will come any more.
    Broken(String),
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Late => f.write_str("it did not answer in time"),
            Missed::Broken(why) => f.write_str(why),
        }
    }
}

/// The master's end of a link.
#[derive(Debug)]
pub struct Answers {
    from: File,
    /// What has arrived of the next message.
    got: Vec<u8>,
}

impl Answers {
    pub fn new(from: File) -> Answers {
        Answers { from, got: Vec::new() }
    }

    /// The next message, waited for no longer than `timeout`. One that is longer than `max` breaks
    /// the link, and is not read.
    pub fn next(&mut self, max: usize, timeout: Duration) -> Result<Said, Missed> {
        let deadline = Instant::now() + timeout;
        loop {
            let len = self.got.get(1..HEAD).and_then(|len| len.first_chunk()).map(|len| u64::from_le_bytes(*len));
            if let Some(n) = len.filter(|&n| n > max as u64) {
                return Err(Missed::Broken(format!("the answer is {n} bytes, more than {max}")));
            }
            let whole = HEAD + len.unwrap_or(0) as usize;
            if len.is_some() && self.got.len() == whole {
                let text = self.got.split_off(HEAD);
                return match std::mem::take(&mut self.got)[0] {
                    STATE => Some(Said::State(text)),
                    CLOSED => std::str::from_utf8(&text).ok().and_then(|addr| addr.parse().ok()).map(Said::Closed),
                    _ => None,
                }
                .ok_or_else(|| Missed::Broken("the worker said something unknown".into()));
            }
            self.wait(deadline)?;
            let have = self.got.len();
            self.got.resize(whole.min(have + STEP), 0);
            let read = self.from.read(&mut self.got[have..]);
            self.got.truncate(have + read.as_ref().map_or(0, |&n| n));
            match read {
                Ok(0) => return Err(Missed::Broken("the worker closed the link".into())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Missed::Broken(e.to_string())),
            }
        }
    }

    /// Waits until something can be read.
    fn wait(&self, deadline: Instant) -> Result<(), Missed> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut p = libc::pollfd { fd: self.from.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd we own, and a timeout in milliseconds.
            match unsafe { libc::poll(&mut p, 1, left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32) } {
                0 if left.is_zero() => return Err(Missed::Late),
                0 => {}
                1.. => return Ok(()),
                _ => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(Missed::Broken(e.to_string()));
                    }
                }
            }
        }
    }
}
