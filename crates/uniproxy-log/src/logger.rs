//! The single background writer thread and the public [`Logger`].

use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use uniproxy_syslog::{Level, LogRecord, LogTargets, TargetStats, Timestamp};

use crate::LogHandle;
use crate::ring::Ring;

/// Where log lines go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    /// Process standard output.
    Stdout,
    /// Process standard error.
    Stderr,
    /// A file opened in append mode and created if missing. It is not
    /// reopened on SIGHUP.
    File(PathBuf),
    /// Lines are formatted and counted, then thrown away.
    Discard,
}

/// Tuning for [`Logger::start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogOptions {
    /// Capacity of each per-thread ring in bytes. It is rounded up to a power
    /// of two, with a minimum of 64. Default: 1 MiB.
    pub ring_bytes_per_thread: usize,
    /// Upper bound on how long written bytes stay in the userspace buffer
    /// while lines keep arriving. An idle writer flushes at once. Default: 50 ms.
    pub flush_every: Duration,
}

impl Default for LogOptions {
    fn default() -> Self {
        LogOptions {
            ring_bytes_per_thread: 1 << 20,
            flush_every: Duration::from_millis(50),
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
    /// # Panics
    ///
    /// Panics if the file sink cannot be opened or the thread cannot be spawned.
    /// Both are startup errors, and the caller has no sensible way to go on
    /// without the log.
    pub fn start(sink: Sink, opts: LogOptions) -> Logger {
        Self::spawn(open_sink(sink), opts, None)
    }

    /// Like [`start`](Self::start), and every line is also sent to each syslog target. The
    /// writer thread does the sending, so a proxy thread never waits on the network. A line
    /// a target cannot take is counted as dropped there (see [`syslog_stats`](Self::syslog_stats)).
    /// Build the targets with [`syslog_targets`](crate::syslog_targets).
    ///
    /// Each line is sent at `info` level, with no `tag` override and the time the writer took it.
    /// A target's own `level` (for example `local0 notice`) filters it out.
    ///
    /// # Panics
    ///
    /// As [`start`](Self::start).
    pub fn start_with_syslog(sink: Sink, opts: LogOptions, syslog: LogTargets) -> Logger {
        Self::spawn(open_sink(sink), opts, Some(syslog))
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
    fn start_writer(out: Box<dyn Write + Send>, opts: LogOptions) -> Logger {
        Self::spawn(out, opts, None)
    }

    fn spawn(out: Box<dyn Write + Send>, opts: LogOptions, syslog: Option<LogTargets>) -> Logger {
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
            out: Out {
                w: BufWriter::with_capacity(WRITE_BUF_BYTES, out),
                failed: false,
            },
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
        let ring = Arc::new(Ring::new(self.ring_cap));
        // The receiver lives as long as the writer. After Logger::drop nobody
        // can call handle(), so a failed send cannot lose a registered ring.
        let _ = self.tx.send(Arc::clone(&ring));
        LogHandle::new(ring, self.writer.clone())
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

fn open_sink(sink: Sink) -> Box<dyn Write + Send> {
    match sink {
        Sink::Stdout => Box::new(io::stdout()),
        Sink::Stderr => Box::new(io::stderr()),
        Sink::Discard => Box::new(io::sink()),
        Sink::File(path) => Box::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap_or_else(|e| panic!("uniproxy-log: cannot open {}: {e}", path.display())),
        ),
    }
}

fn lock(m: &Mutex<LogTargets>) -> MutexGuard<'_, LogTargets> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Write side of the sink. After the first error it discards output and
/// reports the error once, on stderr, so a broken sink cannot stall the writer.
struct Out {
    w: BufWriter<Box<dyn Write + Send>>,
    failed: bool,
}

impl Out {
    fn put(&mut self, bytes: &[u8]) {
        if !self.failed
            && let Err(e) = self.w.write_all(bytes)
        {
            self.fail(e);
        }
    }

    fn flush(&mut self) {
        if !self.failed
            && let Err(e) = self.w.flush()
        {
            self.fail(e);
        }
    }

    fn fail(&mut self, e: io::Error) {
        self.failed = true;
        eprintln!("uniproxy-log: write to sink failed, further log lines are discarded: {e}");
    }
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

/// Splits drained bytes at LF and sends each complete line to the syslog targets.
/// `partial` holds the start of a line whose LF has not arrived yet.
fn forward_lines(partial: &mut Vec<u8>, mut bytes: &[u8], targets: &LogTargets) {
    while let Some(i) = bytes.iter().position(|&b| b == b'\n') {
        let send = |message: &[u8]| {
            targets.send(&LogRecord {
                level: Level::Info,
                timestamp: Timestamp::now(),
                tag: None,
                message,
            });
        };
        if partial.is_empty() {
            send(&bytes[..i]);
        } else {
            partial.extend_from_slice(&bytes[..i]);
            send(partial);
            partial.clear();
        }
        bytes = &bytes[i + 1..];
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
                    moved += m.ring.drain(&mut self.scratch, &mut |b| {
                        out.put(b);
                        if let Some(t) = targets {
                            forward_lines(partial, b, t);
                        }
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
                dirty = false;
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
        self.out.flush();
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
