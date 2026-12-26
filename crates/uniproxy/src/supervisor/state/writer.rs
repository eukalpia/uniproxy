//! Writes the state on a thread of its own: the master must hear signals and replace a worker that has
//! crashed also while a disk hangs.

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Only the newest text matters: what has not been written when the next one comes is not written.
pub(super) struct Writer(Arc<Shared>);

#[derive(Default)]
struct Shared {
    work: Mutex<Work>,
    changed: Condvar,
}

#[derive(Default)]
struct Work {
    next: Option<Vec<u8>>,
    busy: bool,
    /// The last one could not be written.
    failed: bool,
    over: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Work> {
        self.work.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Writer {
    /// `store` writes a text and says whether it could.
    pub(super) fn start(mut store: impl FnMut(&[u8]) -> bool + Send + 'static) -> io::Result<Writer> {
        let shared = Arc::new(Shared::default());
        let own = shared.clone();
        std::thread::Builder::new().name("uniproxy-state-file".into()).spawn(move || {
            loop {
                let mut work = own.changed.wait_while(own.lock(), |w| w.next.is_none() && !w.over).unwrap_or_else(PoisonError::into_inner);
                let Some(text) = work.next.take() else { return };
                work.busy = true;
                drop(work);
                let done = store(&text);
                let mut work = own.lock();
                (work.busy, work.failed) = (false, !done);
                own.changed.notify_all();
            }
        })?;
        Ok(Writer(shared))
    }

    pub(super) fn write(&self, text: Vec<u8>) {
        self.0.lock().next = Some(text);
        self.0.changed.notify_all();
    }

    pub(super) fn has_failed(&self) -> bool {
        self.0.lock().failed
    }

    /// Waits until everything is written, for so long at most. Whether it is.
    pub(super) fn settle(&self, within: Duration) -> bool {
        let waited = self.0.changed.wait_timeout_while(self.0.lock(), within, |w| w.busy || w.next.is_some());
        !waited.unwrap_or_else(PoisonError::into_inner).1.timed_out()
    }
}

/// The thread writes what it still has, and ends.
impl Drop for Writer {
    fn drop(&mut self) {
        self.0.lock().over = true;
        self.0.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_disk_that_hangs_holds_nobody_up_and_gets_the_newest_text() {
        let (begins, begun) = mpsc::channel();
        let (go, may) = mpsc::channel::<bool>();
        let writer = Writer::start(move |text| {
            begins.send(text.to_vec()).unwrap();
            may.recv().unwrap()
        })
        .unwrap();
        let since = Instant::now();
        writer.write(b"one".to_vec());
        assert_eq!(begun.recv().unwrap(), b"one");
        (0..1000u32).for_each(|i| writer.write(i.to_string().into_bytes()));
        assert!(!writer.settle(Duration::from_millis(50)));
        assert!(since.elapsed() < Duration::from_secs(5));
        go.send(false).unwrap();
        assert_eq!(begun.recv().unwrap(), b"999");
        assert!(writer.has_failed());
        writer.write(b"last".to_vec());
        go.send(true).unwrap();
        go.send(true).unwrap();
        assert!(writer.settle(Duration::from_secs(10)) && !writer.has_failed());
        // What it has been given is written also when nobody waits for it.
        writer.write(b"after".to_vec());
        drop(writer);
        go.send(true).unwrap();
        assert_eq!([begun.recv().unwrap(), begun.recv().unwrap()], [b"last".to_vec(), b"after".to_vec()]);
        assert!(begun.recv().is_err(), "the thread has ended");
    }
}
