//! The way from the writer thread to the sink, which may fail: a full disk, a reader of our
//! stdout that has gone.

use std::io::{self, ErrorKind, Write};
use std::time::{Duration, Instant};

/// How long a sink that failed is left alone.
const RETRY: Duration = Duration::from_secs(5);

/// Writes to the sink. After an error it discards what comes, and tries again from time to
/// time, so that the log goes on when the disk has room again.
///
/// Several writers may have the same sink. Each gives it whole lines only, so that no line of one
/// ends up inside a line of another.
pub(crate) struct Out {
    sink: Box<dyn Write + Send>,
    /// What the sink has not got yet.
    held: Vec<u8>,
    /// The sink is given the held lines when they are this long.
    most: usize,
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
        Out { sink, held: Vec::with_capacity(2 * buffer), most: buffer, failure: None, retry: RETRY }
    }

    /// With a sink that does not take anything yet, because of `e`.
    pub(crate) fn failing(sink: Box<dyn Write + Send>, buffer: usize, e: &io::Error) -> Out {
        let mut out = Out::new(sink, buffer);
        out.failed(e);
        out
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
            // What the sink got last may be cut anywhere, and so may be what is held.
            let report = format!("\nuniproxy: the log could not be written for {} s; {} bytes of it are lost\n", f.since.elapsed().as_secs(), f.lost);
            let held = self.held.len();
            self.held.extend_from_slice(report.as_bytes());
            let all = self.held.len();
            if let Err(e) = self.give(all) {
                // The report is made anew the next time.
                let given = all - self.held.len();
                self.held.truncate(held.saturating_sub(given));
                return self.failed(&e);
            }
            self.failure = None;
            bytes = &bytes[start..];
        }
        self.held.extend_from_slice(bytes);
        if self.held.len() < self.most {
            return;
        }
        // Up to the end of the last line. One that is longer than all that may be held is cut.
        let whole = self.held.iter().rposition(|&b| b == b'\n').map(|i| i + 1);
        let Some(end) = whole.or((self.held.len() >= 16 * self.most).then_some(self.held.len())) else { return };
        if let Err(e) = self.give(end) {
            self.failed(&e);
        }
    }

    /// Gives the sink the first `end` of the held bytes. After an error it holds those that the
    /// sink did not take.
    fn give(&mut self, end: usize) -> io::Result<()> {
        let mut given = 0;
        let result = loop {
            if given == end {
                break self.sink.flush();
            }
            match self.sink.write(&self.held[given..end]) {
                Ok(0) => break Err(ErrorKind::WriteZero.into()),
                Ok(n) => given += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // A FIFO opened without blocking is full while its reader is slow.
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => break Err(e),
            }
        };
        self.held.drain(..given);
        result
    }

    pub(crate) fn flush(&mut self) {
        if self.failure.is_none()
            && let Err(e) = self.give(self.held.len())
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
    fn the_sink_gets_whole_lines_until_it_is_flushed() {
        let disk = Disk::default();
        let mut out = Out::new(Box::new(disk.clone()), 8);
        let written = || String::from_utf8(disk.0.lock().unwrap().1.clone()).unwrap();
        out.put(b"one\ntw");
        assert_eq!(written(), "");
        out.put(b"o\nthr");
        assert_eq!(written(), "one\ntwo\n");
        out.put(b"ee is longer than the buffer");
        assert_eq!(written(), "one\ntwo\n");
        out.put(b"\nfour");
        assert_eq!(written(), "one\ntwo\nthree is longer than the buffer\n");
        out.flush();
        assert!(written().ends_with("\nfour"));
        // One without an end does not grow for ever.
        (0..40).for_each(|_| out.put(b"12345678"));
        assert!(out.held.len() < 16 * 8 + 8 && written().len() > 200);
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
