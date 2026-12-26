//! The single background writer thread and the public [`Logger`].

use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use uniproxy_syslog::{Level, LogRecord, LogTargets, TargetStats, Timestamp};

use crate::LogHandle;
use crate::file::LogFile;
use crate::out::Out;
use crate::ring::{Ring, SD_SEP, TAG_SEP};

/// Where log lines go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    /// Process standard output.
    Stdout,
    /// Process standard error.
    Stderr,
    /// A file opened in append mode and created with mode 0640 if missing. The last name is not
    /// followed when it is a link (see `file.rs`). When another file has the name, or none, the log goes
    /// on in that one within a second or so.
    File(PathBuf),
    /// The same, but if it cannot be opened, this is said, and it is tried again every few seconds. Until
    /// then the lines are lost.
    PatientFile(PathBuf),
    /// Lines are formatted and counted, then thrown away.
    Discard,
}

/// Tuning for [`Logger::try_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogOptions {
    /// Capacity of each per-thread ring in bytes. It is rounded up to a power
    /// of two, with a minimum of 64. Default: 1 MiB.
    pub ring_bytes_per_thread: usize,
    /// Upper bound on how long written bytes stay in the userspace buffer
    /// while lines keep arriving. An idle writer flushes at once. Default: 50 ms.
    pub flush_every: Duration,
    /// When the file gets another name, the log goes on in a new one with the old name. Not for a process
    /// that enters a chroot: the name is of another file in there. Default: true.
    pub follow: bool,
}

impl Default for LogOptions {
    fn default() -> Self {
        LogOptions {
            ring_bytes_per_thread: 1 << 20,
            flush_every: Duration::from_millis(50),
            follow: true,
        }
    }
}

const MIN_RING_BYTES: usize = 64;
/// Size of the writer's read-out buffer, which bounds one copy out of a ring.
const SCRATCH_BYTES: usize = 16 * 1024;
/// Size of the buffered writer in front of the sink.
const WRITE_BUF_BYTES: usize = 64 * 1024;

/// Owns the writer thread. Create per-thread [`LogHandle`]s with [`handle`](Self::handle).
///
/// Dropping the logger stops the writer after it has drained every ring and
/// flushed the sink, then joins the thread. Lines that were logged before the
/// drop are therefore on the sink when the drop returns.
pub struct Logger {
    tx: Sender<Arc<Ring>>,
    ring_cap: usize,
    stop: Arc<AtomicBool>,
    writer: Thread,
    join: Option<JoinHandle<()>>,
    /// Syslog targets shared with the writer. Only the writer sends; `syslog_stats` reads.
    syslog: Option<Arc<Mutex<LogTargets>>>,
}

impl Logger {
    /// Starts the writer thread and opens `sink`.
    ///
    /// Fails when the file sink cannot be opened: a link, a directory, a socket or a block device is
    /// refused, and so is a pipe that nobody reads.
    pub fn try_start(sink: Sink, opts: LogOptions) -> io::Result<Logger> {
        Ok(Self::spawn(open_sink(sink, opts.follow)?, opts, None))
    }

    /// Like [`try_start`](Self::try_start), and every line is also sent to each syslog target. The
    /// writer thread does the sending, so a proxy thread never waits on the network. A line
    /// a target cannot take is counted as dropped there (see [`syslog_stats`](Self::syslog_stats)).
    /// Build the targets with [`syslog_targets`](crate::syslog_targets).
    ///
    /// Each line is sent at the level it was logged at, with no `tag` override and the time the
    /// writer took it. A target's own `level` (for example `local0 notice`) may filter it out.
    ///
    /// Fails when the file sink cannot be opened.
    pub fn try_start_with_syslog(sink: Sink, opts: LogOptions, syslog: LogTargets) -> io::Result<Logger> {
        Ok(Self::spawn(open_sink(sink, opts.follow)?, opts, Some(syslog)))
    }

    /// Counters of each syslog target, in the order they were configured. Empty when the
    /// logger has no syslog targets.
    pub fn syslog_stats(&self) -> Vec<TargetStats> {
        match &self.syslog {
            Some(t) => lock(t).stats(),
            None => Vec::new(),
        }
    }

    #[cfg(test)]
    fn start_writer(out: Box<dyn io::Write + Send>, opts: LogOptions) -> Logger {
        Self::spawn(Out::new(out, WRITE_BUF_BYTES), opts, None)
    }

    fn spawn(out: Out, opts: LogOptions, syslog: Option<LogTargets>) -> Logger {
        let syslog = syslog.map(|t| Arc::new(Mutex::new(t)));
        let ring_cap = opts
            .ring_bytes_per_thread
            .max(MIN_RING_BYTES)
            .checked_next_power_of_two()
            .expect("uniproxy-log: ring_bytes_per_thread is too large");
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let writer = Writer {
            rx,
            stop: Arc::clone(&stop),
            rings: Vec::new(),
            out,
            scratch: vec![0; SCRATCH_BYTES],
            flush_every: opts.flush_every,
            pending_dropped: 0,
            syslog: syslog.clone(),
        };
        let join = thread::Builder::new()
            .name("uniproxy-log".into())
            .spawn(move || writer.run())
            .expect("uniproxy-log: cannot spawn writer thread");
        Logger {
            tx,
            ring_cap,
            stop,
            writer: join.thread().clone(),
            join: Some(join),
            syslog,
        }
    }

    /// Creates the producer end of a new per-thread ring. Call this on the
    /// thread that will log (or on another thread, then move the handle over).
    pub fn handle(&self) -> LogHandle {
        self.handle_tagged("")
    }

    /// As [`handle`](Self::handle), with the syslog tag of the lines of this handle. One writer
    /// thread serves any number of tags; each tag costs one ring per thread that logs.
    pub fn handle_tagged(&self, tag: &str) -> LogHandle {
        let ring = Arc::new(Ring::new(self.ring_cap));
        // The receiver lives as long as the writer. After Logger::drop nobody
        // can call handle(), so a failed send cannot lose a registered ring.
        let _ = self.tx.send(Arc::clone(&ring));
        LogHandle::new(ring, self.writer.clone(), self.syslog.is_some(), tag)
    }
}

impl Drop for Logger {
    fn drop(&mut self) {
        self.stop.store(true, Release);
        self.writer.unpark();
        if let Some(join) = self.join.take() {
            // A panicked writer has already printed its message. Nothing more to do here.
            let _ = join.join();
        }
    }
}

fn open_sink(sink: Sink, follow: bool) -> io::Result<Out> {
    let open = |sink| Out::new(sink, WRITE_BUF_BYTES);
    Ok(match sink {
        Sink::Stdout => open(Box::new(io::stdout())),
        Sink::Stderr => open(Box::new(io::stderr())),
        Sink::Discard => open(Box::new(io::sink())),
        Sink::File(path) => open(Box::new(LogFile::open(&path, follow)?)),
        Sink::PatientFile(path) => match LogFile::open(&path, follow) {
            Ok(file) => open(Box::new(file)),
            Err(e) => Out::failing(Box::new(LogFile::closed(&path, follow)), WRITE_BUF_BYTES, &e),
        },
    })
}

fn lock(m: &Mutex<LogTargets>) -> MutexGuard<'_, LogTargets> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Member {
    ring: Arc<Ring>,
    /// Value of the ring's drop counter at the last report.
    seen_dropped: u64,
    /// Bytes of a line that `drain` has delivered in pieces, waiting for its LF.
    partial: Vec<u8>,
}

struct Writer {
    rx: Receiver<Arc<Ring>>,
    stop: Arc<AtomicBool>,
    rings: Vec<Member>,
    out: Out,
    scratch: Vec<u8>,
    flush_every: Duration,
    /// Drops counted since the last `uniproxy: N log lines dropped` report.
    pending_dropped: u64,
    /// Syslog targets. `None` when the logger was started without them.
    syslog: Option<Arc<Mutex<LogTargets>>>,
}

/// Splits drained bytes at LF, and takes the level off each line: the line goes to `out`, and
/// at its level to the syslog targets. `partial` holds the start of a line whose LF has not
/// arrived yet.
fn forward_lines(partial: &mut Vec<u8>, mut bytes: &[u8], targets: &LogTargets, out: &mut Out) {
    while let Some(i) = bytes.iter().position(|&b| b == b'\n') {
        let mut forward = |line: &[u8]| {
            let Some((level, rest)) = line.split_first() else { return };
            let level = Level::from_number(level.wrapping_sub(b'0')).unwrap_or(Level::Info);
            // Layout: level, tag, TAG_SEP, structured data, SD_SEP, message, LF (see `LogHandle::log_sd_at`).
            let (tag, rest) = match rest.iter().position(|&b| b == TAG_SEP) {
                Some(i) => (&rest[..i], &rest[i + 1..]),
                None => (&rest[..0], rest),
            };
            let (sd, message) = match rest.iter().position(|&b| b == SD_SEP) {
                Some(i) => (&rest[..i], &rest[i + 1..]),
                None => (&rest[..0], rest),
            };
            out.put(message);
            let body = &message[..message.len().saturating_sub(1)];
            let tag = std::str::from_utf8(tag).ok().filter(|t| !t.is_empty());
            targets.send(&LogRecord { level, timestamp: Timestamp::now(), tag, message: body, sd });
        };
        let (line, rest) = bytes.split_at(i + 1);
        if partial.is_empty() {
            forward(line);
        } else {
            partial.extend_from_slice(line);
            forward(partial);
            partial.clear();
        }
        bytes = rest;
    }
    partial.extend_from_slice(bytes);
}

impl Writer {
    fn run(mut self) {
        let mut last_flush = Instant::now();
        let mut dirty = false;
        loop {
            // Read the stop flag before draining: anything committed before it
            // was set is then guaranteed to be in one of the rings we drain.
            let stopping = self.stop.load(Acquire);
            while let Ok(ring) = self.rx.try_recv() {
                self.rings.push(Member {
                    ring,
                    seen_dropped: 0,
                    partial: Vec::new(),
                });
            }

            let mut moved = 0;
            {
                let syslog = self.syslog.clone();
                let guard = syslog.as_ref().map(|t| lock(t));
                for m in &mut self.rings {
                    let out = &mut self.out;
                    let partial = &mut m.partial;
                    let targets = guard.as_deref();
                    moved += m.ring.drain(&mut self.scratch, &mut |b| match targets {
                        Some(t) => forward_lines(partial, b, t, out),
                        None => out.put(b),
                    });
                }
            }
            for m in &mut self.rings {
                let now = m.ring.dropped.load(Relaxed);
                self.pending_dropped += now - m.seen_dropped;
                m.seen_dropped = now;
            }
            // A ring whose handle is gone (only we hold it) and is empty is no longer needed.
            self.rings.retain(|m| {
                Arc::strong_count(&m.ring) > 1
                    || m.ring.head.0.load(Acquire) != m.ring.tail.0.load(Relaxed)
            });

            dirty |= moved > 0 || self.pending_dropped > 0;
            let idle = moved == 0;
            if dirty && (idle || stopping || last_flush.elapsed() >= self.flush_every) {
                self.report_drops();
                self.out.flush();
                dirty = self.out.is_behind();
                last_flush = Instant::now();
            }
            if idle && stopping {
                break;
            }
            if idle {
                thread::park_timeout(self.flush_every);
            }
        }

        // Late lines are counted as dropped from here on.
        for m in &self.rings {
            m.ring.closed.store(true, Release);
        }
        self.report_drops();
        self.out.finish();
    }

    fn report_drops(&mut self) {
        if self.pending_dropped > 0 {
            let msg = format!("uniproxy: {} log lines dropped\n", self.pending_dropped);
            self.out.put(msg.as_bytes());
            self.pending_dropped = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    /// A sink whose writes block until the gate is opened.
    #[derive(Clone)]
    struct Gate(Arc<(Mutex<bool>, Condvar)>);

    impl Gate {
        fn closed() -> Self {
            Gate(Arc::new((Mutex::new(false), Condvar::new())))
        }
        fn open(&self) {
            let (m, c) = &*self.0;
            *m.lock().unwrap() = true;
            c.notify_all();
        }
    }

    impl Write for Gate {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (m, c) = &*self.0;
            let mut open = m.lock().unwrap();
            while !*open {
                open = c.wait(open).unwrap();
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn full_ring_drops_and_counts_without_blocking() {
        let gate = Gate::closed();
        let opts = LogOptions {
            ring_bytes_per_thread: 256,
            flush_every: Duration::from_millis(1),
            ..LogOptions::default()
        };
        let logger = Logger::start_writer(Box::new(gate.clone()), opts);
        let h = logger.handle();

        // The writer is stuck in write(), so the ring fills and stays full.
        let start = Instant::now();
        for i in 0..1_000_000u64 {
            h.log(|lb| {
                lb.push_str("burst ");
                lb.push_u64(i);
            });
        }
        let elapsed = start.elapsed();

        assert!(h.dropped() > 0, "a full ring must drop lines");
        assert!(
            elapsed < Duration::from_secs(10),
            "producer blocked: {elapsed:?}"
        );
        gate.open();
        drop(logger);
    }

    #[test]
    fn lines_logged_after_logger_drop_are_counted_as_dropped() {
        let logger = Logger::start_writer(Box::new(io::sink()), LogOptions::default());
        let h = logger.handle();
        drop(logger);
        h.log(|lb| lb.push_str("late"));
        assert_eq!(h.dropped(), 1);
    }
}
