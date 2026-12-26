//! Delivery mechanisms. Nothing on the caller's path blocks:
//!
//! - UDP and unix datagrams use non-blocking sockets. EAGAIN is a drop.
//! - UDP to a server whose name is not known yet, TCP and stdio hand frames to a worker thread through a bounded byte queue. The worker
//!   connects with backoff (1 s doubling to 30 s), writes, and re-sends the frame after a
//!   failure, up to a few failed writes: a frame the peer refuses every time is dropped, so that it
//!   cannot hold up the ones behind it. A full queue, or a contended queue lock, is a drop. When
//!   the target is dropped, the worker still writes what is queued, as long as the peer answers.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::ring::LINE_COST;
use crate::server::Addresses;

/// Failed writes of one frame after which it is dropped.
const FRAME_FAILURES: u32 = 3;
/// How long the drop of a target waits for its last frames.
const LAST_WRITES: Duration = Duration::from_secs(1);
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
    /// The worker has ended.
    done: bool,
}

/// Bounded frame queue shared by a caller and its worker.
pub(crate) struct Shared {
    state: Mutex<QueueState>,
    ready: Condvar,
    limit: usize,
}

impl Shared {
    /// The worker holds the lock only to take a frame out, never while it writes: waiting for it
    /// is short, and giving up instead would lose a line now and then for no reason.
    fn enqueue(&self, frame: Vec<u8>, counters: &Counters) -> bool {
        // A frame costs its bytes and what its allocation costs, as a ring line does: a queue of
        // one-byte frames would otherwise hold many times its limit in memory.
        let cost = frame.len() + LINE_COST;
        let mut state = lock(&self.state);
        if state.closed || state.bytes + cost > self.limit {
            drop(state);
            counters.dropped();
            return false;
        }
        state.bytes += cost;
        state.frames.push_back(frame);
        drop(state);
        self.ready.notify_one();
        true
    }
}

/// Owns the worker's shared queue. Dropping it gives the worker a moment to write what is queued:
/// the process may end right after.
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
                done: false,
            }),
            ready: Condvar::new(),
            limit,
        });
        let worker_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name(name)
            .spawn(move || {
                run_worker(&worker_shared, &counters, connect);
                lock(&worker_shared.state).done = true;
                worker_shared.ready.notify_all();
            })?;
        Ok(Queue { shared })
    }

    pub(crate) fn enqueue(&self, frame: Vec<u8>, counters: &Counters) -> bool {
        self.shared.enqueue(frame, counters)
    }
}

impl Queue {
    /// Takes no more frames, and gives the worker a moment for those that it has.
    pub(crate) fn finish(&self) {
        let mut state = lock(&self.shared.state);
        state.closed = true;
        self.shared.ready.notify_all();
        let until = Instant::now() + LAST_WRITES;
        while let Some(left) = until.checked_duration_since(Instant::now()).filter(|_| !state.done) {
            state = self.shared.ready.wait_timeout(state, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.finish();
    }
}

fn lock(m: &Mutex<QueueState>) -> MutexGuard<'_, QueueState> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where the frames of a queue go.
pub(crate) trait Sink {
    /// Whether the frame has been sent. `false`: it is lost and counted, and the next one may do better. An error:
    /// the sink is of no use any more.
    fn send(&mut self, frame: &[u8]) -> io::Result<bool>;
}

impl<W: Write> Sink for W {
    fn send(&mut self, frame: &[u8]) -> io::Result<bool> {
        self.write_all(frame).and_then(|()| self.flush()).map(|()| true)
    }
}

/// Opens a fresh sink. Called again after every failure.
pub(crate) trait Connect: Send {
    fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>>;
}

pub(crate) struct TcpConnect(pub Addresses);

impl Connect for TcpConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
        for addr in self.0.get().map_err(io::Error::other)? {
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

/// Every frame is a datagram.
pub(crate) struct UdpConnect {
    pub addrs: Addresses,
    pub counters: Arc<Counters>,
}

impl Connect for UdpConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>> {
        let dest = *self.addrs.get().map_err(io::Error::other)?.first().ok_or(io::ErrorKind::NotFound)?;
        Ok(Box::new(Datagrams { socket: udp_socket(&dest)?, dest, counters: self.counters.clone() }))
    }
}

/// A socket to send to `dest` with.
pub(crate) fn udp_socket(dest: &SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(if dest.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
}

struct Datagrams {
    socket: UdpSocket,
    dest: SocketAddr,
    counters: Arc<Counters>,
}

impl Sink for Datagrams {
    /// One that the system does not take is lost, as it is with a server that is known: the next one may
    /// be shorter.
    fn send(&mut self, frame: &[u8]) -> io::Result<bool> {
        let is_sent = self.socket.send_to(frame, self.dest).is_ok();
        if !is_sent {
            self.counters.error();
        }
        Ok(is_sent)
    }
}

pub(crate) struct StdoutConnect;

impl Connect for StdoutConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>> {
        Ok(Box::new(io::stdout()))
    }
}

pub(crate) struct StderrConnect;

impl Connect for StderrConnect {
    fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>> {
        Ok(Box::new(io::stderr()))
    }
}

fn run_worker(shared: &Shared, counters: &Counters, mut connect: Box<dyn Connect>) {
    let mut conn: Option<Box<dyn Sink + Send>> = None;
    let mut backoff = BACKOFF_MIN;
    while let Some(frame) = next_frame(shared) {
        let mut failed_writes = 0;
        loop {
            if conn.is_none() {
                match connect.connect() {
                    Ok(sink) => conn = Some(sink),
                    Err(_) => {
                        counters.error();
                        if !wait_again(shared, counters, backoff) {
                            return;
                        }
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                        continue;
                    }
                }
            }
            let Some(sink) = conn.as_mut() else { continue };
            match sink.send(&frame) {
                Ok(is_sent) => {
                    if is_sent {
                        counters.sent();
                    }
                    backoff = BACKOFF_MIN;
                    break;
                }
                Err(_) => {
                    counters.error();
                    conn = None;
                    failed_writes += 1;
                    if failed_writes == FRAME_FAILURES {
                        counters.dropped();
                        break;
                    }
                    if !wait_again(shared, counters, backoff) {
                        return;
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }
}

/// Waits before the next try. `false` when the queue is closed: then nothing more will come, so
/// the frames that are left are dropped and counted, without another wait.
fn wait_again(shared: &Shared, counters: &Counters, backoff: Duration) -> bool {
    if pause(shared, backoff) {
        return true;
    }
    let mut state = lock(&shared.state);
    for _ in 0..state.frames.len() {
        counters.dropped();
    }
    state.frames.clear();
    state.bytes = 0;
    false
}

/// Waits for the next frame. Returns `None` once the queue is closed and empty: frames that were
/// queued before the close are still written.
fn next_frame(shared: &Shared) -> Option<Vec<u8>> {
    let mut state = lock(&shared.state);
    loop {
        if let Some(frame) = state.frames.pop_front() {
            state.bytes -= frame.len() + LINE_COST;
            return Some(frame);
        }
        if state.closed {
            return None;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes into a shared log. A write of a frame that contains "poison" fails.
    struct Fake(Arc<Mutex<Vec<u8>>>);

    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.windows(6).any(|w| w == b"poison") {
                return Err(io::Error::other("refused"));
            }
            lock_log(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn lock_log(m: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl Connect for Fake {
        fn connect(&mut self) -> io::Result<Box<dyn Sink + Send>> {
            Ok(Box::new(Written(self.0.clone())))
        }
    }

    #[test]
    fn a_frame_the_peer_refuses_every_time_does_not_hold_up_the_next_one() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let counters = Arc::new(Counters::default());
        let queue = Queue::spawn("test".into(), 1 << 16, Box::new(Fake(log.clone())), counters.clone()).unwrap();
        assert!(queue.enqueue(b"poison".to_vec(), &counters));
        assert!(queue.enqueue(b"after".to_vec(), &counters));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !lock_log(&log).ends_with(b"after") {
            assert!(Instant::now() < deadline, "the frame behind the poisoned one was never written");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(counters.dropped.load(Ordering::Relaxed), 1, "the poisoned frame is dropped once");
    }

    #[test]
    fn frames_queued_before_the_target_is_dropped_are_still_written() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let counters = Arc::new(Counters::default());
        let queue = Queue::spawn("test".into(), 1 << 16, Box::new(Fake(log.clone())), counters.clone()).unwrap();
        assert!(queue.enqueue(b"one".to_vec(), &counters));
        assert!(queue.enqueue(b"two".to_vec(), &counters));
        drop(queue);
        assert_eq!(*lock_log(&log), b"onetwo");
    }
}
