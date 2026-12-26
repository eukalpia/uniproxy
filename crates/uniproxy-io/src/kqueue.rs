//! kqueue poller (macOS, FreeBSD): edge-triggered (`EV_CLEAR`) read and write filters,
//! registered once per fd; `EVFILT_USER` for cross-thread wake-ups.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::driver::{Event, NOTIFY_KEY};
use crate::sys::cvt;

const NOTIFY_IDENT: libc::uintptr_t = 0;
/// Taken in one go. With more of them, the first would wait until all the others are read: with
/// 256, 1 in 100 requests over TCP missed a whole turn of the loop and took twice the time of the
/// others. Fewer than 128 only cost speed.
const MAX_EVENTS: usize = 128;

struct Shared {
    kq: OwnedFd,
    /// Set by `notify`, cleared by the poller: coalesces wake-ups into one syscall.
    pending: AtomicBool,
}

pub(crate) struct Poller {
    shared: Arc<Shared>,
    changes: Vec<libc::kevent>,
    out: Vec<libc::kevent>,
    /// For tests: the system refuses what is registered.
    #[cfg(test)]
    pub(crate) is_full: bool,
}

fn kev(ident: libc::uintptr_t, filter: i16, flags: u16, fflags: u32, udata: u64) -> libc::kevent {
    libc::kevent {
        ident,
        filter,
        flags,
        fflags,
        data: 0,
        udata: udata as usize as *mut libc::c_void,
    }
}

impl Poller {
    pub(crate) fn new() -> io::Result<Poller> {
        // SAFETY: kqueue(2) has no memory preconditions.
        let fd = cvt(unsafe { libc::kqueue() })?;
        // SAFETY: `fd` was just created and is owned by nobody else.
        let kq = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: plain fcntl on our own descriptor.
        cvt(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
        let reg = [kev(NOTIFY_IDENT, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0, NOTIFY_KEY)];
        // SAFETY: `reg` is a valid changelist of 1 entry; no eventlist.
        cvt(unsafe { libc::kevent(fd, reg.as_ptr(), 1, ptr::null_mut(), 0, ptr::null()) })?;
        Ok(Poller {
            shared: Arc::new(Shared { kq, pending: AtomicBool::new(false) }),
            changes: Vec::with_capacity(64),
            out: Vec::with_capacity(MAX_EVENTS),
            #[cfg(test)]
            is_full: false,
        })
    }

    pub(crate) fn notifier(&self) -> Notifier {
        Notifier { shared: self.shared.clone() }
    }

    /// Queues the registration; it is submitted with the next `wait`.
    pub(crate) fn register(&mut self, fd: RawFd, key: u64) -> io::Result<()> {
        let flags = libc::EV_ADD | libc::EV_CLEAR;
        #[cfg(test)]
        if self.is_full {
            // (There is no such filter.)
            self.changes.push(kev(fd as libc::uintptr_t, -99, flags, 0, key));
            return Ok(());
        }
        self.changes.push(kev(fd as libc::uintptr_t, libc::EVFILT_READ, flags, 0, key));
        self.changes.push(kev(fd as libc::uintptr_t, libc::EVFILT_WRITE, flags, 0, key));
        Ok(())
    }

    /// Removes `fd` immediately (not batched): the caller is about to close it, and a
    /// batched delete could hit a new socket that reuses the number.
    pub(crate) fn deregister(&mut self, fd: RawFd) -> io::Result<()> {
        let ident = fd as libc::uintptr_t;
        let before = self.changes.len();
        self.changes.retain(|c| c.ident != ident);
        if self.changes.len() != before {
            return Ok(()); // never reached the kernel
        }
        let del = [
            kev(ident, libc::EVFILT_READ, libc::EV_DELETE, 0, 0),
            kev(ident, libc::EVFILT_WRITE, libc::EV_DELETE, 0, 0),
        ];
        for c in &del {
            // SAFETY: valid 1-entry changelist, no eventlist.
            let r = unsafe { libc::kevent(self.shared.kq.as_raw_fd(), c, 1, ptr::null_mut(), 0, ptr::null()) };
            if r == -1 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn wait(&mut self, events: &mut Vec<Event>, timeout: Option<Duration>) -> io::Result<()> {
        // Cap tv_sec well below the BSD/macOS kevent limit so extreme durations cannot EINVAL or wrap.
        const MAX_KEVENT_SECS: u64 = 100_000_000;
        let ts;
        let ts_ptr = match timeout {
            Some(d) => {
                ts = libc::timespec {
                    tv_sec: d.as_secs().min(MAX_KEVENT_SECS) as libc::time_t,
                    tv_nsec: d.subsec_nanos() as libc::c_long,
                };
                &ts as *const libc::timespec
            }
            None => ptr::null(),
        };
        self.out.clear();
        // SAFETY: changelist and eventlist point to valid arrays of the given lengths;
        // `out` has capacity MAX_EVENTS and we set its length to what the kernel wrote.
        let n = unsafe {
            libc::kevent(
                self.shared.kq.as_raw_fd(),
                self.changes.as_ptr(),
                self.changes.len() as libc::c_int,
                self.out.as_mut_ptr(),
                MAX_EVENTS as libc::c_int,
                ts_ptr,
            )
        };
        if n == -1 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                // EINTR: the changelist was not applied. Keep it and report nothing.
                return Ok(());
            }
            self.changes.clear();
            return Err(e);
        }
        self.changes.clear();
        // SAFETY: the kernel initialized the first `n` entries.
        unsafe { self.out.set_len(n as usize) };

        for k in &self.out {
            let key = k.udata as usize as u64;
            if k.filter == libc::EVFILT_USER {
                self.shared.pending.swap(false, Ordering::AcqRel);
                continue;
            }
            if k.flags & libc::EV_ERROR != 0 {
                events.push(Event { key, readable: false, writable: false, more: false, left: false, refused: k.data as i32 });
                continue;
            }
            let readable = k.filter == libc::EVFILT_READ;
            let writable = k.filter == libc::EVFILT_WRITE;
            // Urgent data ends a read as well, and the filter does not tell about it: every read
            // has to be followed by another.
            // (The end of the write side may be our own doing.)
            let left = readable && k.flags & libc::EV_EOF != 0;
            events.push(Event { key, readable, writable, more: true, left, refused: 0 });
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
        let c = kev(NOTIFY_IDENT, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER, NOTIFY_KEY);
        // SAFETY: valid 1-entry changelist, no eventlist; the kqueue fd is kept open by `shared`.
        unsafe { libc::kevent(self.shared.kq.as_raw_fd(), &c, 1, ptr::null_mut(), 0, ptr::null()) };
    }
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notifier")
    }
}
