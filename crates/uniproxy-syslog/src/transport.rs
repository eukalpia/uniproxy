//! Delivery mechanisms. Nothing on the caller's path blocks:
//!
//! - UDP and unix datagrams use non-blocking sockets. EAGAIN is a drop.
//! - TCP and stdio hand frames to a worker thread through a bounded byte queue. The worker
//!   connects with backoff (1 s doubling to 30 s), writes, and re-sends the frame after a
//!   failure. A full queue, or a contended queue lock, is a drop.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-target counters. Read them through `TargetStats`.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    pub errors: AtomicU64,
}

impl Counters {
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }

    fn sent(&self) {
        self.sent.fetch_add(1, Ordering::Relaxed);
    }

    fn dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// How a line is framed on a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    /// Line followed by LF (stdio).
    Lf,
    /// RFC 6587 octet counting: `<len> <line>`, no LF (TCP).
    OctetCount,
}

pub(crate) enum Transport {
    Udp {
        socket: UdpSocket,
        dest: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        socket: std::os::unix::net::UnixDatagram,
        path: PathBuf,
    },
    Queued {
        queue: Queue,
        framing: Framing,
    },
    Ring(Arc<crate::ring::Ring>),
}

impl Transport {
    /// Sends one rendered line (no LF). Returns true when it was sent or queued.
    pub(crate) fn emit(&self, line: &[u8], counters: &Counters) -> bool {
        match self {
            Transport::Udp { socket, dest } => {
                let frame = with_lf(line);
                match socket.send_to(&frame, dest) {
                    Ok(n) if n == frame.len() => {
                        counters.sent();
                        true
                    }
                    Ok(_) => {
                        counters.error();
                        false
                    }
                    Err(e) => record_send_error(&e, counters),
                }
            }
            #[cfg(unix)]
            Transport::Unix { socket, path } => {
                let frame = with_lf(line);
                match socket.send_to(&frame, path) {
                    Ok(n) if n == frame.len() => {
                        counters.sent();
                        true
                    }
                    Ok(_) => {
                        counters.error();
                        false
                    }
                    Err(e) => record_send_error(&e, counters),
                }
            }
            Transport::Queued { queue, framing } => {
                let frame = match framing {
                    Framing::Lf => with_lf(line),
                    Framing::OctetCount => {
                        let mut frame = format!("{} ", line.len()).into_bytes();
                        frame.extend_from_slice(line);
                        frame
                    }
                };
                queue.enqueue(frame, counters)
            }
            Transport::Ring(ring) => {
                if ring.push(line) {
                    counters.sent();
                    true
                } else {
                    counters.dropped();
                    false
                }
            }
        }
    }
}

fn with_lf(line: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(line.len() + 1);
    frame.extend_from_slice(line);
    frame.push(b'\n');
    frame
}

/// EAGAIN means the kernel buffer is full: a drop. Anything else is an error.
fn record_send_error(e: &io::Error, counters: &Counters) -> bool {
    if e.kind() == io::ErrorKind::WouldBlock {
        counters.dropped();
    } else {
        counters.error();
    }
    false
}

struct QueueState {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
}

/// Bounded frame queue shared by a caller and its worker.
pub(crate) struct Shared {
    state: Mutex<QueueState>,
    ready: Condvar,
    limit: usize,
}

impl Shared {
    fn enqueue(&self, frame: Vec<u8>, counters: &Counters) -> bool {
        let mut state = match self.state.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                counters.dropped();
                return false;
            }
        };
        if state.bytes + frame.len() > self.limit {
            drop(state);
            counters.dropped();
            return false;
        }
        state.bytes += frame.len();
        state.frames.push_back(frame);
        drop(state);
        self.ready.notify_one();
        true
    }
}

/// Owns the worker's shared queue. Dropping it asks the worker to exit.
pub(crate) struct Queue {
    shared: Arc<Shared>,
}

impl Queue {
    /// Starts a worker thread that writes frames produced by `connect`.
    pub(crate) fn spawn(
        name: String,
        limit: usize,
        connect: Box<dyn Connect>,
        counters: Arc<Counters>,
    ) -> io::Result<Queue> {
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState {
                frames: VecDeque::new(),
                bytes: 0,
                closed: false,
            }),
            ready: Condvar::new(),
            limit,
        });
        let worker_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name(name)
            .spawn(move || run_worker(worker_shared, counters, connect))?;
        Ok(Queue { shared })
    }

    pub(crate) fn enqueue(&self, frame: Vec<u8>, counters: &Counters) -> bool {
        self.shared.enqueue(frame, counters)
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        lock(&self.shared.state).closed = true;
        self.shared.ready.notify_all();
    }
}

fn lock(m: &Mutex<QueueState>) -> MutexGuard<'_, QueueState> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Opens a fresh byte sink. Called again after every failure.
pub(crate) trait Connect: Send {
    fn connect(&mut self) -> io::Result<Box<dyn Write + Send>>;
}

pub(crate) struct TcpConnect {
    pub addrs: Vec<SocketAddr>,
}

impl Connect for TcpConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Write + Send>> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
        for addr in &self.addrs {
            match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
                    return Ok(Box::new(stream));
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

pub(crate) struct StdoutConnect;

impl Connect for StdoutConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(io::stdout()))
    }
}

pub(crate) struct StderrConnect;

impl Connect for StderrConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(io::stderr()))
    }
}

fn run_worker(shared: Arc<Shared>, counters: Arc<Counters>, mut connect: Box<dyn Connect>) {
    let mut conn: Option<Box<dyn Write + Send>> = None;
    let mut backoff = BACKOFF_MIN;
    while let Some(frame) = next_frame(&shared) {
        loop {
            if conn.is_none() {
                match connect.connect() {
                    Ok(sink) => conn = Some(sink),
                    Err(_) => {
                        counters.error();
                        if !pause(&shared, backoff) {
                            return;
                        }
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                        continue;
                    }
                }
            }
            let Some(sink) = conn.as_mut() else { continue };
            match sink.write_all(&frame).and_then(|()| sink.flush()) {
                Ok(()) => {
                    counters.sent();
                    backoff = BACKOFF_MIN;
                    break;
                }
                Err(_) => {
                    counters.error();
                    conn = None;
                    if !pause(&shared, backoff) {
                        return;
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }
}

/// Waits for the next frame. Returns `None` once the queue is closed.
fn next_frame(shared: &Shared) -> Option<Vec<u8>> {
    let mut state = lock(&shared.state);
    loop {
        if state.closed {
            return None;
        }
        if let Some(frame) = state.frames.pop_front() {
            state.bytes -= frame.len();
            return Some(frame);
        }
        state = shared
            .ready
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Sleeps for `dur` unless the queue is closed first. Returns false when closed.
fn pause(shared: &Shared, dur: Duration) -> bool {
    let deadline = Instant::now() + dur;
    let mut state = lock(&shared.state);
    loop {
        if state.closed {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        state = shared
            .ready
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}
