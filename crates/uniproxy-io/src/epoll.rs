//! epoll poller (Linux): every fd registered once, edge-triggered, for both directions;
//! an eventfd for cross-thread wake-ups.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::driver::{Event, NOTIFY_KEY};
use crate::sys::cvt;

/// Taken in one go. With more of them, the first would wait until all the others are read: with
/// 256, 1 in 100 requests over TCP missed a whole turn of the loop and took twice the time of the
/// others. Fewer than 128 only cost speed.
const MAX_EVENTS: usize = 128;

struct Shared {
    efd: OwnedFd,
    /// Set by `notify`, cleared by the poller: coalesces wake-ups into one syscall.
    pending: AtomicBool,
}

pub(crate) struct Poller {
    ep: OwnedFd,
    shared: Arc<Shared>,
    out: Vec<libc::epoll_event>,
    /// For tests: as if the system had no room for another one.
    #[cfg(test)]
    pub(crate) is_full: bool,
}

fn ctl(ep: RawFd, op: libc::c_int, fd: RawFd, events: u32, key: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: key };
    // SAFETY: `ev` is a valid epoll_event for the duration of the call.
    cvt(unsafe { libc::epoll_ctl(ep, op, fd, &mut ev) }).map(drop)
}

impl Poller {
    pub(crate) fn new() -> io::Result<Poller> {
        // SAFETY: no memory preconditions.
        let ep = cvt(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        // SAFETY: just created, owned by nobody else.
        let ep = unsafe { OwnedFd::from_raw_fd(ep) };
        // SAFETY: no memory preconditions.
        let efd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        // SAFETY: just created, owned by nobody else.
        let efd = unsafe { OwnedFd::from_raw_fd(efd) };
        ctl(ep.as_raw_fd(), libc::EPOLL_CTL_ADD, efd.as_raw_fd(), (libc::EPOLLIN | libc::EPOLLET) as u32, NOTIFY_KEY)?;
        Ok(Poller {
            ep,
            shared: Arc::new(Shared { efd, pending: AtomicBool::new(false) }),
            out: Vec::with_capacity(MAX_EVENTS),
            #[cfg(test)]
            is_full: false,
        })
    }

    pub(crate) fn notifier(&self) -> Notifier {
        Notifier { shared: self.shared.clone() }
    }

    pub(crate) fn register(&mut self, fd: RawFd, key: u64) -> io::Result<()> {
        #[cfg(test)]
        if self.is_full {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let ev = libc::EPOLLIN | libc::EPOLLPRI | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLET;
        ctl(self.ep.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, ev as u32, key)
    }

    pub(crate) fn deregister(&mut self, fd: RawFd) -> io::Result<()> {
        ctl(self.ep.as_raw_fd(), libc::EPOLL_CTL_DEL, fd, 0, 0)
    }

    pub(crate) fn wait(&mut self, events: &mut Vec<Event>, timeout: Option<Duration>) -> io::Result<()> {
        let ms = match timeout {
            None => -1,
            // Round up so a sub-millisecond timer does not turn into a busy loop.
            Some(d) => d.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as libc::c_int,
        };
        self.out.clear();
        // SAFETY: `out` has capacity MAX_EVENTS; we set its length to what the kernel wrote.
        let n = unsafe { libc::epoll_wait(self.ep.as_raw_fd(), self.out.as_mut_ptr(), MAX_EVENTS as libc::c_int, ms) };
        if n == -1 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(e);
        }
        // SAFETY: the kernel initialized the first `n` entries.
        unsafe { self.out.set_len(n as usize) };

        for ev in &self.out {
            let key = ev.u64;
            let e = ev.events as libc::c_int;
            if key == NOTIFY_KEY {
                let mut v = 0u64;
                // SAFETY: reads 8 bytes into `v`; drains the counter.
                unsafe { libc::read(self.shared.efd.as_raw_fd(), &mut v as *mut u64 as *mut libc::c_void, 8) };
                self.shared.pending.swap(false, Ordering::AcqRel);
                continue;
            }
            let err = e & (libc::EPOLLERR | libc::EPOLLHUP) != 0;
            let more = err || e & (libc::EPOLLRDHUP | libc::EPOLLPRI) != 0;
            let readable = more || e & libc::EPOLLIN != 0;
            let writable = err || e & libc::EPOLLOUT != 0;
            let left = err || e & libc::EPOLLRDHUP != 0;
            events.push(Event { key, readable, writable, more, left, refused: 0 });
        }
        Ok(())
    }
}

/// Wakes a driver's `poll` from any thread.
#[derive(Clone)]
pub struct Notifier {
    shared: Arc<Shared>,
}

impl Notifier {
    pub fn notify(&self) {
        if self.shared.pending.swap(true, Ordering::AcqRel) {
            return; // a wake-up is already on its way
        }
        let v = 1u64;
        // SAFETY: writes 8 bytes from `v`; the eventfd is kept open by `shared`.
        unsafe { libc::write(self.shared.efd.as_raw_fd(), &v as *const u64 as *const libc::c_void, 8) };
    }
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notifier")
    }
}
