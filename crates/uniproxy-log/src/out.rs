//! The way from the writer thread to the sink, which may fail: a full disk, a reader of our
//! stdout that has gone.

use std::io::{self, ErrorKind, Write};
use std::time::{Duration, Instant};

/// How long a sink that failed is left alone.
const RETRY: Duration = Duration::from_secs(5);

/// How long a sink that is full may take nothing at all before it counts as failed. Meanwhile the lines of the
/// proxy are kept in its rings.
const PATIENCE: Duration = Duration::from_secs(1);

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
    patience: Duration,
}

struct Failure {
    since: Instant,
    tried: Instant,
    /// Bytes thrown away.
    lost: u64,
    /// They end within a line, whose rest is to come.
    is_cut: bool,
}

impl Out {
    pub(crate) fn new(sink: Box<dyn Write + Send>, buffer: usize) -> Out {
        Out { sink, held: Vec::with_capacity(2 * buffer), most: buffer, failure: None, retry: RETRY, patience: PATIENCE }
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
            let start = start.filter(|_| f.tried.elapsed() >= self.retry);
            f.lost += start.unwrap_or(bytes.len()) as u64;
            let rest = &bytes[start.unwrap_or(bytes.len())..];
            if start.is_none() || !self.try_again() {
                if let Some(f) = &mut self.failure {
                    f.lost += rest.len() as u64;
                    f.is_cut = bytes.last().is_some_and(|&b| b != b'\n');
                }
                return;
            }
            bytes = rest;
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

    /// Gives the sink that has failed what is held, and says how much is lost. Whether it has taken that.
    fn try_again(&mut self) -> bool {
        let Some(f) = &self.failure else { return true };
        // What the sink got last may be cut anywhere, and so may be what is held.
        let report = format!("\nuniproxy: the log could not be written for {} s; {} bytes of it are lost\n", f.since.elapsed().as_secs(), f.lost);
        let held = self.held.len();
        self.held.extend_from_slice(report.as_bytes());
        let all = self.held.len();
        if let Err(e) = self.give(all) {
            // The report is made anew the next time.
            let given = all - self.held.len();
            self.held.truncate(held.saturating_sub(given));
            self.failed(&e);
            return false;
        }
        self.failure = None;
        true
    }

    /// Gives the sink the first `end` of the held bytes. After an error it holds those that the
    /// sink did not take.
    fn give(&mut self, end: usize) -> io::Result<()> {
        let mut given = 0;
        let mut since = None;
        let result = loop {
            if given == end {
                break self.sink.flush();
            }
            match self.sink.write(&self.held[given..end]) {
                Ok(0) => break Err(ErrorKind::WriteZero.into()),
                Ok(n) => (given, since) = (given + n, None),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // A FIFO opened without blocking is full while its reader is slow. One that reads nothing
                // has failed: the syslog servers get their lines from this thread too.
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let is_still_full = self.failure.is_some() && given == 0;
                    if is_still_full || since.get_or_insert_with(Instant::now).elapsed() >= self.patience {
                        break Err(io::Error::new(ErrorKind::TimedOut, "nobody reads it"));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => break Err(e),
            }
        };
        self.held.drain(..given);
        result
    }

    /// Gives the sink all that is held. One that has failed is tried again when it is time.
    pub(crate) fn flush(&mut self) {
        match &self.failure {
            None => {
                if let Err(e) = self.give(self.held.len()) {
                    self.failed(&e);
                }
            }
            Some(f) if self.is_behind() && !f.is_cut && f.tried.elapsed() >= self.retry => _ = self.try_again(),
            Some(_) => {}
        }
    }

    /// The last flush: nothing comes any more, so a sink that has failed is tried once more now.
    pub(crate) fn finish(&mut self) {
        if self.is_behind() {
            self.try_again();
        } else {
            self.flush();
        }
    }

    /// The sink has failed, and has not got everything since.
    pub(crate) fn is_behind(&self) -> bool {
        self.failure.as_ref().is_some_and(|f| f.lost > 0 || !self.held.is_empty())
    }

    fn failed(&mut self, e: &io::Error) {
        let now = Instant::now();
        match &mut self.failure {
            Some(f) => f.tried = now,
            None => {
                self.failure = Some(Failure { since: now, tried: now, lost: 0, is_cut: false });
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

    /// What is held when the sink fails is not lost when no other line comes, or when it was the last one.
    #[test]
    fn what_is_held_is_given_without_another_line() {
        for is_last in [false, true] {
            let disk = Disk::default();
            let mut out = Out::new(Box::new(disk.clone()), 64);
            let full = |is: bool| disk.0.lock().unwrap().0 = is;
            full(true);
            out.put(b"one\n");
            out.flush();
            out.put(b"two\nand the beg");
            full(false);
            out.flush();
            assert!(out.is_behind() && disk.0.lock().unwrap().1.is_empty(), "it is left alone for a while");
            if is_last {
                out.finish();
            } else {
                out.retry = Duration::ZERO;
                out.flush();
                assert!(out.is_behind(), "the rest of a line is to come");
                out.put(b"inning\n");
                out.flush();
            }
            let text = String::from_utf8(disk.0.lock().unwrap().1.clone()).unwrap();
            assert!(text.starts_with("one\n\nuniproxy: the log could not be written for 0 s; ") && !text.contains("inning"), "{text}");
            assert!(!out.is_behind());
            assert_eq!(text.lines().count(), 3, "{text}");
        }
    }

    /// A pipe whose reader takes `at_once` bytes now and then, or nothing.
    struct Pipe {
        reads: Arc<Mutex<Option<usize>>>,
        turn: usize,
        got: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Pipe {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.turn += 1;
            match *self.reads.lock().unwrap() {
                Some(at_once) if self.turn.is_multiple_of(4) => {
                    let n = b.len().min(at_once);
                    self.got.lock().unwrap().extend_from_slice(&b[..n]);
                    Ok(n)
                }
                _ => Err(ErrorKind::WouldBlock.into()),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_slow_reader_gets_everything_and_one_that_has_stopped_holds_up_nobody() {
        let (reads, got) = (Arc::new(Mutex::new(Some(10))), Arc::new(Mutex::new(Vec::new())));
        let mut out = Out::new(Box::new(Pipe { reads: reads.clone(), turn: 0, got: got.clone() }), 64);
        out.patience = Duration::from_millis(100);
        let line = b"a line of twenty-six byte\n";
        // All of it takes longer than the patience: what counts is that something is read.
        let since = Instant::now();
        while since.elapsed() < 3 * out.patience {
            out.put(&line.repeat(10));
        }
        out.flush();
        assert!(out.failure.is_none() && got.lock().unwrap().len().is_multiple_of(line.len()));

        *reads.lock().unwrap() = None;
        let since = Instant::now();
        for _ in 0..1000 {
            out.put(&line.repeat(10));
            out.flush();
        }
        assert!(out.is_behind());
        assert!(since.elapsed() < 5 * out.patience, "{:?}", since.elapsed());
        out.finish();
        assert!(since.elapsed() < 5 * out.patience, "{:?}", since.elapsed());
    }
}
