//! The way from the writer thread to the sink, which may fail: a full disk, a reader of our
//! stdout that has gone.

use std::io::{self, BufWriter, Write};
use std::time::{Duration, Instant};

/// How long a sink that failed is left alone.
const RETRY: Duration = Duration::from_secs(5);

/// Writes to the sink. After an error it discards what comes, and tries again from time to
/// time, so that the log goes on when the disk has room again.
pub(crate) struct Out {
    w: BufWriter<Box<dyn Write + Send>>,
    failure: Option<Failure>,
    retry: Duration,
}

struct Failure {
    since: Instant,
    tried: Instant,
    /// Bytes thrown away.
    lost: u64,
}

impl Out {
    pub(crate) fn new(sink: Box<dyn Write + Send>, buffer: usize) -> Out {
        Out { w: BufWriter::with_capacity(buffer, sink), failure: None, retry: RETRY }
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) {
        let mut bytes = bytes;
        if let Some(f) = &mut self.failure {
            // It goes on where a line begins.
            let start = bytes.iter().position(|&b| b == b'\n').map(|i| i + 1);
            let due = f.tried.elapsed() >= self.retry;
            let Some(start) = start.filter(|_| due) else {
                f.lost += bytes.len() as u64;
                return;
            };
            f.lost += start as u64;
            // The buffer may still hold the end of what was written last, cut anywhere.
            let report = format!("\nuniproxy: the log could not be written for {} s; {} bytes of it are lost\n", f.since.elapsed().as_secs(), f.lost);
            if let Err(e) = self.w.write_all(report.as_bytes()).and_then(|()| self.w.flush()) {
                return self.failed(&e);
            }
            self.failure = None;
            bytes = &bytes[start..];
        }
        if let Err(e) = self.w.write_all(bytes) {
            self.failed(&e);
        }
    }

    pub(crate) fn flush(&mut self) {
        if self.failure.is_none()
            && let Err(e) = self.w.flush()
        {
            self.failed(&e);
        }
    }

    fn failed(&mut self, e: &io::Error) {
        let now = Instant::now();
        match &mut self.failure {
            Some(f) => f.tried = now,
            None => {
                self.failure = Some(Failure { since: now, tried: now, lost: 0 });
                // Not `eprintln!`: it panics when stderr has gone too.
                let _ = io::stderr().write_all(format!("uniproxy: the log cannot be written: {e}\n").as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A disk that is full at times.
    #[derive(Clone, Default)]
    struct Disk(Arc<Mutex<(bool, Vec<u8>)>>);

    impl Write for Disk {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let mut d = self.0.lock().unwrap();
            if d.0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            d.1.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_log_goes_on_when_the_sink_works_again() {
        let disk = Disk::default();
        let mut out = Out::new(Box::new(disk.clone()), 64);
        out.retry = Duration::ZERO;
        out.put(b"one\n");
        out.flush();
        disk.0.lock().unwrap().0 = true;
        out.put(b"two\n");
        out.flush(); // fails: "two" stays in the buffer
        out.put(b"three\n"); // tried, and fails again
        disk.0.lock().unwrap().0 = false;
        out.put(b"rest of a line\nfour\n");
        out.flush();
        let text = String::from_utf8(disk.0.lock().unwrap().1.clone()).unwrap();
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty() && !l.contains("could not be written")).collect();
        assert_eq!(lines, ["one", "two", "four"], "{text}");
        assert!(text.contains("could not be written for 0 s"), "{text}");
    }

    #[test]
    fn a_sink_that_failed_is_left_alone_for_a_while() {
        let disk = Disk::default();
        let mut out = Out::new(Box::new(disk.clone()), 64);
        disk.0.lock().unwrap().0 = true;
        out.put(b"one\n");
        out.flush();
        disk.0.lock().unwrap().0 = false;
        out.put(b"two\n");
        out.flush();
        assert!(disk.0.lock().unwrap().1.is_empty());
        assert_eq!(out.failure.as_ref().map(|f| f.lost), Some(4));
    }
}
