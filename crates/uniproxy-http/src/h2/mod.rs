//! HTTP/2 clients (TLS with ALPN `h2`, or cleartext h2c with prior knowledge).
//!
//! One connection = a reader (feeds bytes into the sans-IO [`Connection`] and dispatches
//! events), a flusher (writes `pending_output`), and one task per stream. They share the
//! connection through a `RefCell` that is never held across an `.await`. What a stream does
//! with its request is in [`stream`]; the rest of the proxy sees the same request and the same
//! exchange as for HTTP/1.
//!
//! Memory: request body bytes wait for the stream's task, and the client gets its window back
//! only as the task passes them on. A slow server therefore stops the one upload that goes to
//! it; the reader never stops, so the other streams and all control frames go on. One client
//! can make us hold at most the connection window (1 MiB). Responses wait in the connection's
//! output, which is bounded too (`max_pending_output`), whatever windows the client grants.

mod stream;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h2srv::{Connection, ErrorCode, Event, ServerSettings};
use uniproxy_rt::{self as rt, AsyncStream, JoinHandle};

use crate::client_conn::ClientConn;
use crate::h1::Counted;
use crate::service::Worker;

/// A single-waiter wake-up flag.
#[derive(Default)]
struct Notify {
    set: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Notify {
    fn notify(&self) {
        self.set.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if self.set.replace(false) {
                return Poll::Ready(());
            }
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// A stream while its request is being served.
#[derive(Default)]
struct StreamIn {
    body: VecDeque<Vec<u8>>,
    /// Bytes in `body`.
    waiting: usize,
    ended: bool,
    data: Rc<Notify>,
    writable: Rc<Notify>,
    task: Option<JoinHandle>,
}

struct Shared {
    conn: RefCell<Connection>,
    streams: RefCell<HashMap<u32, StreamIn>>,
    /// Output is pending.
    out: Notify,
    closed: Cell<bool>,
    /// Asks the reader to stop (idle timeout, timer failure).
    stop: Notify,
    /// The flusher wrote some output (the reader may feed held-back input again).
    flushed: Notify,
    /// Loop time of the last bytes from the client.
    last_read: Cell<std::time::Instant>,
    /// The server this connection used last (`prefer_last_server`).
    last_server: Cell<Option<usize>>,
}

impl Shared {
    fn flush_soon(&self) {
        self.out.notify();
    }

    /// Starts keeping a stream's request body (DATA frames) for its task.
    fn register(&self, id: u32, ended: bool) -> Signals {
        let st = StreamIn { ended, ..StreamIn::default() };
        let signals = Signals { data: st.data.clone(), writable: st.writable.clone() };
        self.streams.borrow_mut().insert(id, st);
        signals
    }

    /// Forgets a stream, and the body bytes nobody took. Returns its task, if it still runs.
    fn unregister(&self, id: u32) -> Option<JoinHandle> {
        let st = self.streams.borrow_mut().remove(&id)?;
        self.consumed(id, st.waiting);
        st.task
    }

    /// `n` bytes of a stream's body have left our memory: the client may send as many more.
    fn consumed(&self, id: u32, n: usize) {
        self.conn.borrow_mut().consumed(id, n);
        self.flush_soon();
    }
}

/// What a stream's task waits for.
struct Signals {
    /// Body bytes arrived, or the body ended.
    data: Rc<Notify>,
    /// The client granted window.
    writable: Rc<Notify>,
}

fn now_ms(w: &Worker) -> u64 {
    rt::now().saturating_duration_since(w.svc.epoch).as_millis() as u64
}

/// Serves one HTTP/2 connection. `first` holds bytes already read (h2c preface).
pub(crate) async fn serve_h2<C: AsyncStream + 'static>(
    client: C,
    first: Buf,
    conn: ClientConn,
    w: Rc<Worker>,
) {
    let _counted = Counted::open(&w, &conn);
    let conn = Rc::new(conn);
    let sh = Rc::new(Shared {
        conn: RefCell::new(Connection::new(ServerSettings::default())),
        streams: RefCell::new(HashMap::new()),
        out: Notify::default(),
        closed: Cell::new(false),
        stop: Notify::default(),
        flushed: Notify::default(),
        last_read: Cell::new(rt::now()),
        last_server: Cell::new(None),
    });
    let client = Rc::new(client);
    let flusher = rt::spawn(flush_loop(client.clone(), sh.clone(), w.clone(), conn.clone()));
    let ticker = rt::spawn(tick_loop(sh.clone(), w.clone()));
    sh.flush_soon(); // our SETTINGS

    let mut buf = Some(first);
    loop {
        // Feed everything buffered; the connection may stop early under backpressure.
        let res = {
            let b = buf.as_ref().expect("buffer");
            sh.conn.borrow_mut().feed(b.as_slice(), now_ms(&w))
        };
        let consumed = match res {
            Ok(n) => {
                buf.as_mut().expect("buffer").advance(n);
                n
            }
            Err(_) => break, // GOAWAY queued; flushed below
        };
        let events = dispatch(&sh, &w, &conn);
        sh.flush_soon();
        if sh.conn.borrow().is_closed() {
            break;
        }
        let leftover = !buf.as_ref().expect("buffer").is_empty();
        if leftover && (consumed > 0 || events > 0) {
            continue; // more complete frames may follow (or the event queue had filled up)
        }
        if leftover && !sh.conn.borrow().pending_output().is_empty() {
            // `feed` held input back because our output is not written yet: wait for the
            // flusher, not for the client (which is waiting for us).
            sh.flushed.wait().await;
            continue;
        }
        let mut b = buf.take().expect("buffer");
        b.compact();
        if b.spare_mut().is_empty() {
            let cap = b.capacity();
            b = crate::io::grow(b, 2 * cap);
        }
        // Only a stop request interrupts the read: a timeout here would drop the buffer
        // and with it any partial frame (timers live in `tick_loop`).
        let mut recv = std::pin::pin!(client.recv(b));
        let mut stop = std::pin::pin!(sh.stop.wait());
        let got = poll_fn(|cx| {
            if stop.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            recv.as_mut().poll(cx).map(Some)
        })
        .await;
        match got {
            None => break,
            Some((Ok(0) | Err(_), _)) => break,
            Some((Ok(_), b)) => {
                sh.last_read.set(rt::now());
                buf = Some(b);
            }
        }
    }
    // Wind down: stop stream tasks, flush what is queued (GOAWAY), close.
    for (_, st) in sh.streams.borrow_mut().drain() {
        if let Some(t) = st.task {
            t.abort();
        }
    }
    sh.closed.set(true);
    sh.flush_soon();
    let _ = rt::timeout(Duration::from_secs(1), async {
        while !sh.conn.borrow().pending_output().is_empty() {
            sh.flushed.wait().await;
        }
    })
    .await;
    flusher.abort();
    ticker.abort();
    let _ = client.shutdown_write().await;
}

/// Connection timers: SETTINGS ACK timeout (inside `Connection::tick`) and the keep-alive
/// idle timeout when no stream is open.
async fn tick_loop(sh: Rc<Shared>, w: Rc<Worker>) {
    loop {
        rt::sleep(Duration::from_millis(500)).await;
        if sh.closed.get() {
            return;
        }
        if rt::shutdown_requested() {
            // Graceful shutdown: GOAWAY (in-flight streams finish), then close when idle.
            sh.conn.borrow_mut().go_away(ErrorCode::NO_ERROR);
            sh.flush_soon();
            if sh.conn.borrow().open_streams() == 0 {
                sh.stop.notify();
                return;
            }
        }
        let failed = sh.conn.borrow_mut().tick(now_ms(&w)).is_err();
        let idle_for = rt::now().saturating_duration_since(sh.last_read.get());
        let idle = sh.conn.borrow().open_streams() == 0 && idle_for >= w.svc.opts.keepalive_timeout;
        if idle {
            sh.conn.borrow_mut().go_away(ErrorCode::NO_ERROR);
        }
        if failed || idle {
            sh.flush_soon();
            sh.stop.notify();
            return;
        }
    }
}

/// Writes the connection's output. A client that takes nothing for `write_timeout` is gone.
async fn flush_loop<C: AsyncStream>(client: Rc<C>, sh: Rc<Shared>, w: Rc<Worker>, conn: Rc<ClientConn>) {
    let limit = w.svc.opts.write_timeout;
    loop {
        let chunk = {
            let c = sh.conn.borrow();
            let out = c.pending_output();
            if out.is_empty() {
                None
            } else {
                let n = out.len().min(64 * 1024);
                Some(out[..n].to_vec())
            }
        };
        match chunk {
            None => {
                if sh.closed.get() {
                    return;
                }
                sh.out.wait().await;
            }
            Some(bytes) => {
                let n = bytes.len();
                if crate::io::send(&*client, Buf::from_vec(bytes), limit.into()).await.is_err() {
                    sh.closed.set(true);
                    sh.stop.notify();
                    return;
                }
                sh.conn.borrow_mut().consume_output(n);
                dispatch(&sh, &w, &conn); // streams that waited for room in the output
                sh.flushed.notify();
            }
        }
    }
}

/// Handles every queued event; returns how many there were.
fn dispatch(sh: &Rc<Shared>, w: &Rc<Worker>, conn: &Rc<ClientConn>) -> usize {
    let mut count = 0;
    loop {
        let ev = sh.conn.borrow_mut().poll_event();
        let Some(ev) = ev else { return count };
        count += 1;
        match ev {
            Event::Request { stream, headers, end_stream } => stream::start(sh, w, conn, stream, headers, end_stream),
            Event::Data { stream, data, end_stream } => {
                let n = data.len();
                let mut streams = sh.streams.borrow_mut();
                match streams.get_mut(&stream) {
                    Some(st) => {
                        if n > 0 {
                            st.waiting += n;
                            st.body.push_back(data);
                        }
                        st.ended |= end_stream;
                        st.data.notify();
                    }
                    None => sh.consumed(stream, n), // nobody waits for it any more
                }
            }
            // Request trailers are not forwarded to HTTP/1 servers (rarely used; gRPC needs
            // HTTP/2 to the server, which comes later).
            Event::Trailers { stream, .. } => {
                if let Some(st) = sh.streams.borrow_mut().get_mut(&stream) {
                    st.ended = true;
                    st.data.notify();
                }
            }
            Event::Reset { stream, .. } => {
                if let Some(task) = sh.unregister(stream) {
                    task.abort();
                }
            }
            Event::Writable { stream } => {
                if let Some(st) = sh.streams.borrow().get(&stream) {
                    st.writable.notify();
                }
            }
            Event::GoAway { .. } => {}
        }
    }
}

/// True when `b` starts with the HTTP/2 connection preface (h2c prior knowledge).
pub(crate) fn is_preface(b: &[u8]) -> bool {
    const P: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    b.len() >= 16 && P.starts_with(&b[..b.len().min(P.len())])
}
