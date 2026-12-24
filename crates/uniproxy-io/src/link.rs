//! The link from a worker to its master: the readiness pipe, kept open once the worker serves.
//! The master asks for the worker's state with SIGUSR1 and reads one message: its length as 8
//! bytes, little endian, then the text. Nothing else crosses the link. A worker that is not
//! supervised has no link.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// The bytes of the length before a message.
const LEN: usize = 8;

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

/// Sends one message on the worker's end. It waits while the master does not read.
pub fn send(fd: RawFd, text: &[u8]) -> io::Result<()> {
    let mut all = Vec::with_capacity(LEN + text.len());
    all.extend_from_slice(&(text.len() as u64).to_le_bytes());
    all.extend_from_slice(text);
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
    /// What has arrived of the next message, its length included.
    got: Vec<u8>,
}

impl Answers {
    pub fn new(from: File) -> Answers {
        Answers { from, got: Vec::new() }
    }

    /// The next message, waited for no longer than `timeout`. One that is longer than `max` breaks
    /// the link, and is not read.
    pub fn next(&mut self, max: usize, timeout: Duration) -> Result<Vec<u8>, Missed> {
        let deadline = Instant::now() + timeout;
        loop {
            let len = self.got.first_chunk().map(|len| u64::from_le_bytes(*len));
            if let Some(n) = len.filter(|&n| n > max as u64) {
                return Err(Missed::Broken(format!("the answer is {n} bytes, more than {max}")));
            }
            let whole = LEN + len.unwrap_or(0) as usize;
            if len.is_some() && self.got.len() == whole {
                return Ok(std::mem::take(&mut self.got).split_off(LEN));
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
            let left = deadline.checked_duration_since(Instant::now()).ok_or(Missed::Late)?;
            let mut p = libc::pollfd { fd: self.from.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd we own, and a timeout in milliseconds.
            match unsafe { libc::poll(&mut p, 1, left.as_millis().clamp(1, i32::MAX as u128) as i32) } {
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
