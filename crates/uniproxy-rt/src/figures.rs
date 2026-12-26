//! What each thread of the runtime has done and has to do, for whoever looks into a process that does not do well
//! (`show activity`, `show threads`). A thread writes it down ten times a second, when it measures its lag
//! ([`crate::overload`]): nobody else ever waits for it.

use std::sync::Mutex;
use std::time::Duration;

use crate::overload::{self, MAX_THREADS};

/// The work of one thread, as it was within the last tenth of a second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Work {
    /// The turns of its loop since it began, and the tasks that it has run in them.
    pub turns: u64,
    pub ran: u64,
    /// The tasks that it has, and those of them that are ready to run.
    pub tasks: usize,
    pub ready: usize,
    /// Pipes for the bodies that are not copied.
    pub pipes_used: usize,
    pub pipes_free: usize,
}

/// A thread of the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thread {
    pub work: Work,
    /// How much of the last half second it had nothing to do, percent.
    pub idle: u8,
    /// How late its loop came to a timer the last time.
    pub lag: Duration,
}

/// (The lock is held for a copy, and only the thread itself and whoever asks take it.)
static WORK: [Mutex<Work>; MAX_THREADS] = [const { Mutex::new(Work { turns: 0, ran: 0, tasks: 0, ready: 0, pipes_used: 0, pipes_free: 0 }) }; MAX_THREADS];

pub(crate) fn note(index: usize, work: Work) {
    // If somebody reads it now, the next time will do.
    if let Some(Ok(mut kept)) = WORK.get(index).map(Mutex::try_lock) {
        *kept = work;
    }
}

/// All threads that have clients, in their order.
pub fn threads() -> Vec<Thread> {
    let of = |index: usize| Thread { work: *WORK[index].lock().unwrap_or_else(|p| p.into_inner()), idle: overload::idle_of(index), lag: overload::lag_of(index) };
    (0..overload::threads()).map(of).collect()
}
