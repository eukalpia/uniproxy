//! Bidirectional byte forwarding between two connected sockets.
//!
//! Both directions run concurrently inside one future. EOF in one direction is
//! propagated as a half-close (`shutdown_write`) to the other side, and forwarding goes
//! on in the remaining direction until it ends too. The connection is idle when no byte
//! moved in either direction for as long as an end that something is expected of may be
//! silent: a long download with a silent client is not idle.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_config::model::{TcpTimeouts, Timeouts};
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use crate::pace::{Pace, Way};

/// How forwarding ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Both directions reached EOF.
    Closed,
    /// No traffic in either direction for as long as the client may be silent.
    ClientIdle,
    /// The same with the server.
    ServerIdle,
    /// Reading from the client or writing to it failed (reset, broken pipe, ...).
    ClientLost,
    /// The same with the server.
    ServerLost,
}

/// Outcome of [`pipe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Bytes from `client` to `server`.
    pub up: u64,
    /// Bytes from `server` to `client`.
    pub down: u64,
    pub end: End,
}

/// How long the two ends may be silent when they are expected to send something or to take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patience {
    pub client: Duration,
    pub server: Duration,
    /// Once the end has been told that it gets nothing more (HAProxy `timeout client-fin` and
    /// `server-fin`).
    pub client_fin: Duration,
    pub server_fin: Duration,
}

impl Patience {
    /// Another limit for both ends. Those of half-closed connections stay, unless they are longer.
    pub fn with(self, both: Duration) -> Patience {
        Patience { client: both, server: both, client_fin: self.client_fin.min(both), server_fin: self.server_fin.min(both) }
    }
}

impl From<Duration> for Patience {
    fn from(all: Duration) -> Patience {
        Patience { client: all, server: all, client_fin: all, server_fin: all }
    }
}

impl From<&TcpTimeouts> for Patience {
    fn from(t: &TcpTimeouts) -> Patience {
        let client = t.client.unwrap_or(t.idle);
        Patience { client, server: t.idle, client_fin: t.client_fin.unwrap_or(client), server_fin: t.server_fin.unwrap_or(t.idle) }
    }
}

/// Of a tunnel (WebSocket), where `tunnel` counts for both ends.
impl From<&Timeouts> for Patience {
    fn from(t: &Timeouts) -> Patience {
        let client = t.tunnel.or(t.client).unwrap_or(t.idle);
        let server = t.tunnel.unwrap_or(t.idle);
        Patience { client, server, client_fin: t.client_fin.unwrap_or(client), server_fin: t.server_fin.unwrap_or(server) }
    }
}

/// What one direction waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waits {
    /// Its source has to send something.
    Source,
    /// Its sink has to take something.
    Sink,
    /// It is over.
    Nothing,
}

/// The two directions, and when a byte last moved.
struct Course {
    up: Cell<Waits>,
    down: Cell<Waits>,
    last: Cell<Instant>,
}

impl Course {
    /// When the silence is too long, and whose silence that is.
    fn ends(&self, p: &Patience) -> (Instant, End) {
        let (up, down) = (self.up.get(), self.down.get());
        let client = if down == Waits::Nothing { p.client_fin } else { p.client };
        let server = if up == Waits::Nothing { p.server_fin } else { p.server };
        let of_server = down == Waits::Source || up == Waits::Sink;
        let of_client = up == Waits::Source || down == Waits::Sink;
        match of_server && !(of_client && client <= server) {
            true => (self.last.get() + server, End::ServerIdle),
            false => (self.last.get() + client, End::ClientIdle),
        }
    }
}

/// Forwards `client` ⇄ `server` until both sides close, one fails, or the pair is idle.
/// `count` is told about all bytes as they come. The caller closes both sockets afterwards (by
/// dropping them).
pub async fn pipe<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, patience: impl Into<Patience>, count: impl Fn(Way, u64)) -> Stats {
    pipe_at(client, server, patience, &Pace::default(), count).await
}

/// [`pipe`] under the bandwidth limits of `pace`.
pub async fn pipe_at<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, patience: impl Into<Patience>, pace: &Pace, count: impl Fn(Way, u64)) -> Stats {
    let patience = patience.into();
    let course = Course { up: Cell::new(Waits::Source), down: Cell::new(Waits::Source), last: Cell::new(Instant::now()) };
    let (moved_up, moved_down) = (Cell::new(0), Cell::new(0));
    let moved = |way, sum: &Cell<u64>, n| {
        sum.set(sum.get() + n);
        count(way, n);
    };
    let (from_client, from_server) = ([End::ClientLost, End::ServerLost], [End::ServerLost, End::ClientLost]);
    let mut up = pin!(one_way(client, server, from_client, (&course.up, &course.last), (pace, Way::Up), |n| moved(Way::Up, &moved_up, n)));
    let mut down = pin!(one_way(server, client, from_server, (&course.down, &course.last), (pace, Way::Down), |n| moved(Way::Down, &moved_down, n)));
    // One timer per connection, set again only when it fires (HAProxy keeps a single
    // expiry date per stream the same way) or when it would be late, instead of a timer per recv.
    let (mut set_for, _) = course.ends(&patience);
    let mut timer = rt::sleep_until(set_for);
    let (mut up_res, mut down_res) = (None, None);
    let end = poll_fn(|cx| {
        if up_res.is_none()
            && let Poll::Ready(r) = up.as_mut().poll(cx)
        {
            up_res = Some(r);
        }
        if down_res.is_none()
            && let Poll::Ready(r) = down.as_mut().poll(cx)
        {
            down_res = Some(r);
        }
        match (up_res, down_res) {
            (Some(End::Closed), Some(End::Closed)) => return Poll::Ready(End::Closed),
            (Some(lost), _) | (_, Some(lost)) if lost != End::Closed => return Poll::Ready(lost),
            _ => {}
        }
        loop {
            let (at, _) = course.ends(&patience);
            if at < set_for {
                (set_for, timer) = (at, rt::sleep_until(at));
            }
            if Pin::new(&mut timer).poll(cx).is_pending() {
                return Poll::Pending;
            }
            let (at, end) = course.ends(&patience);
            if at <= Instant::now() {
                return Poll::Ready(end);
            }
            (set_for, timer) = (at, rt::sleep_until(at));
        }
    })
    .await;
    Stats { up: moved_up.get(), down: moved_down.get(), end }
}

/// Copies `from` → `to` until EOF, and then half-closes `to`. Tells `moved` about the bytes.
/// Returns `Closed`, or which of the two is `lost`.
async fn one_way<F: AsyncStream, T: AsyncStream>(
    from: &F,
    to: &T,
    lost: [End; 2],
    (waits, last): (&Cell<Waits>, &Cell<Instant>),
    (pace, way): (&Pace, Way),
    moved: impl Fn(u64),
) -> End {
    let [from_lost, to_lost] = lost;
    // The other direction may wait for its turn, which is later than now.
    let moves = |at: Instant| last.set(last.get().max(at));
    let mut buf = rt::buf_pool().get();
    loop {
        waits.set(Waits::Source);
        let (r, b) = from.recv(buf).await;
        buf = b;
        match r {
            Ok(0) => {
                waits.set(Waits::Nothing);
                return match to.shutdown_write().await {
                    // Not connected: it has closed as well, which the other direction finds out.
                    Err(e) if e.kind() != ErrorKind::NotConnected => to_lost,
                    _ => End::Closed,
                };
            }
            Ok(n) => {
                moves(rt::now());
                waits.set(Waits::Sink);
                moved(n as u64);
                let filled = buf.spare_mut().is_empty();
                while pace.limits(way) && !buf.is_empty() {
                    let n = pace.some(way, buf.len(), moves).await;
                    if n == buf.len() {
                        break;
                    }
                    let piece = Buf::from_vec(buf.as_slice()[..n].to_vec());
                    buf.advance(n);
                    if to.send_all(piece).await.0.is_err() {
                        return to_lost;
                    }
                    moves(rt::now());
                }
                let (r, b) = to.send_all(buf).await;
                buf = b;
                if r.is_err() {
                    return to_lost;
                }
                moves(rt::now());
                buf.clear();
                // Much at once gets a larger buffer until less comes: there are not many of them,
                // and a tunnel can last for hours.
                if buf.capacity() < rt::LARGE_BUF_SIZE && filled {
                    buf = rt::large_buf().unwrap_or(buf);
                } else if buf.capacity() == rt::LARGE_BUF_SIZE && n <= rt::LARGE_BUF_SIZE / 4 {
                    buf = rt::buf_pool().get();
                }
            }
            Err(_) => return from_lost,
        }
    }
}
