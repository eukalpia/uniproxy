//! Bidirectional byte forwarding between two connected sockets.
//!
//! Both directions run concurrently inside one future. EOF in one direction is
//! propagated as a half-close (`shutdown_write`) to the other side, and forwarding goes
//! on in the remaining direction until it ends too. The connection is idle when no byte
//! moved in either direction for `idle` — a long download with a silent client is not idle
//! (HAProxy advises equal client/server timeouts in TCP mode for the same reason).

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_rt::{self as rt, AsyncStream};

/// How forwarding ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Both directions reached EOF.
    Closed,
    /// No traffic in either direction for the idle timeout.
    Idle,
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

/// Which way bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// To the server.
    Up,
    /// To the client.
    Down,
}

/// Forwards `client` ⇄ `server` until both sides close, one fails, or the pair is idle.
/// `count` is told about all bytes as they come. The caller closes both sockets afterwards (by
/// dropping them).
pub async fn pipe<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, idle: Duration, count: impl Fn(Way, u64)) -> Stats {
    let last = Cell::new(Instant::now());
    let (moved_up, moved_down) = (Cell::new(0), Cell::new(0));
    let moved = |way, sum: &Cell<u64>, n| {
        sum.set(sum.get() + n);
        count(way, n);
    };
    let (from_client, from_server) = ([End::ClientLost, End::ServerLost], [End::ServerLost, End::ClientLost]);
    let mut up = pin!(one_way(client, server, from_client, &last, |n| moved(Way::Up, &moved_up, n)));
    let mut down = pin!(one_way(server, client, from_server, &last, |n| moved(Way::Down, &moved_down, n)));
    // One timer per connection, re-armed only when it fires (HAProxy keeps a single
    // expiry date per stream the same way), instead of a timer per recv.
    let mut watchdog = pin!(async {
        loop {
            let deadline = last.get() + idle;
            rt::sleep_until(deadline).await;
            if last.get() + idle <= Instant::now() {
                return;
            }
        }
    });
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
        if watchdog.as_mut().poll(cx).is_ready() {
            return Poll::Ready(End::Idle);
        }
        Poll::Pending
    })
    .await;
    Stats { up: moved_up.get(), down: moved_down.get(), end }
}

/// Copies `from` → `to` until EOF, and then half-closes `to`. Tells `moved` about the bytes.
/// Returns `Closed`, or which of the two is `lost`.
async fn one_way<F: AsyncStream, T: AsyncStream>(from: &F, to: &T, lost: [End; 2], last: &Cell<Instant>, moved: impl Fn(u64)) -> End {
    let [from_lost, to_lost] = lost;
    let mut buf = rt::buf_pool().get();
    loop {
        let (r, b) = from.recv(buf).await;
        buf = b;
        match r {
            Ok(0) => {
                return match to.shutdown_write().await {
                    // Not connected: it has closed as well, which the other direction finds out.
                    Err(e) if e.kind() != ErrorKind::NotConnected => to_lost,
                    _ => End::Closed,
                };
            }
            Ok(n) => {
                last.set(rt::now());
                moved(n as u64);
                let (r, b) = to.send_all(buf).await;
                buf = b;
                if r.is_err() {
                    return to_lost;
                }
                last.set(rt::now());
                buf.clear();
            }
            Err(_) => return from_lost,
        }
    }
}
