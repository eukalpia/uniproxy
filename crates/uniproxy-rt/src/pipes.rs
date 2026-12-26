//! The pipes of a thread, for bodies that are not copied on their way ([`uniproxy_io::splice`]).

use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use uniproxy_io::splice::Pipe;

use crate::exec::{try_with, with};

/// As many are in use at a time per thread, at most: each has two of the files that a process may open.
static MOST: AtomicUsize = AtomicUsize::new(64);

/// A pipe for each that may be in use, and no more, `most` per thread. 0: none at all.
pub fn limit_pipes(most: usize) {
    MOST.store(most, Ordering::Relaxed);
}

/// The system has refused to do this, and will again.
static REFUSED: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
pub(crate) struct Pipes {
    free: Vec<Pipe>,
    out: usize,
}

impl Pipes {
    /// Those in use, and those that wait for it.
    pub(crate) fn counts(&self) -> [usize; 2] {
        [self.out, self.free.len()]
    }
}

/// How many pipes there may be on `threads` threads.
pub fn most_pipes(threads: usize) -> usize {
    let works = cfg!(target_os = "linux") && !REFUSED.load(Ordering::Relaxed);
    if works { MOST.load(Ordering::Relaxed) * threads } else { 0 }
}

/// A pipe of this thread. It goes back when it is dropped empty.
pub struct Lent(Option<Pipe>);

/// An empty pipe. `None`: all are in use, or there are none here.
pub fn pipe() -> Option<Lent> {
    if cfg!(not(target_os = "linux")) || REFUSED.load(Ordering::Relaxed) {
        return None;
    }
    with(|rt| {
        let mut pipes = rt.pipes.borrow_mut();
        if pipes.out >= MOST.load(Ordering::Relaxed) {
            return None;
        }
        let pipe = pipes.free.pop().or_else(|| Pipe::new().ok())?;
        pipes.out += 1;
        Some(Lent(Some(pipe)))
    })
}

/// No more pipes: a call has failed as it does where they do not work (an old system, a filter of system
/// calls).
pub fn give_up_pipes() {
    REFUSED.store(true, Ordering::Relaxed);
}

/// Whether `e`, of the first use of a pipe, means that this system does not know them or does not let this
/// process have them.
pub fn lacks_pipes(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied)
}

impl Deref for Lent {
    type Target = Pipe;
    fn deref(&self) -> &Pipe {
        self.0.as_ref().expect("until it is dropped")
    }
}

impl DerefMut for Lent {
    fn deref_mut(&mut self) -> &mut Pipe {
        self.0.as_mut().expect("until it is dropped")
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let empty = self.0.take().filter(|p| p.holds() == 0);
        try_with(|rt| {
            let mut pipes = rt.pipes.borrow_mut();
            pipes.out -= 1;
            pipes.free.extend(empty);
        });
    }
}
