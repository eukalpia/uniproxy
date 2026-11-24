//! Bidirectional byte forwarding between two connected sockets.
//!
//! Both directions run concurrently inside one future. EOF in one direction is
//! propagated as a half-close (`shutdown_write`) to the other side, and forwarding goes
//! on in the remaining direction until it ends too. The connection is idle when no byte
//! moved in either direction for `idle` — a long download with a silent client is not idle
//! (HAProxy advises equal client/server timeouts in TCP mode for the same reason).

use std::cell::Cell;
use std::future::{Future, poll_fn};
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
    /// A read or write failed (reset, broken pipe, ...).
    Error,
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

/// Forwards `client` ⇄ `server` until both sides close, one fails, or the pair is idle.
/// The caller closes both sockets afterwards (by dropping them).
pub async fn pipe<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, idle: Duration) -> Stats {
    let last = Cell::new(Instant::now());
    let mut up = pin!(one_way(client, server, &last));
    let mut down = pin!(one_way(server, client, &last));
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
    let idle_hit = poll_fn(|cx| {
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
        let failed = |r: &Option<(u64, End)>| matches!(r, Some((_, End::Error)));
        if failed(&up_res) || failed(&down_res) || (up_res.is_some() && down_res.is_some()) {
            return Poll::Ready(false);
        }
        if watchdog.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await;
    let (u, ue) = up_res.unwrap_or((0, End::Idle));
    let (d, de) = down_res.unwrap_or((0, End::Idle));
    let end = if idle_hit {
        End::Idle
    } else if ue == End::Error || de == End::Error {
        End::Error
    } else {
        End::Closed
    };
    // A direction cut short by the other's end did not report its bytes; acceptable for
    // stats since the connection is torn down anyway.
    Stats { up: u, down: d, end }
}

/// Copies `from` → `to` until EOF (then half-closes `to`) or an error.
/// Returns the bytes copied and how it ended (`Closed` = clean EOF).
async fn one_way<F: AsyncStream, T: AsyncStream>(from: &F, to: &T, last: &Cell<Instant>) -> (u64, End) {
    let mut total = 0u64;
    let mut buf = rt::buf_pool().get();
    loop {
        let (r, b) = from.recv(buf).await;
        buf = b;
        match r {
            Ok(0) => {
                return match to.shutdown_write().await {
                    Ok(()) => (total, End::Closed),
                    Err(_) => (total, End::Error),
                };
            }
            Ok(n) => {
                last.set(rt::now());
                total += n as u64;
                let (r, b) = to.send_all(buf).await;
                buf = b;
                if r.is_err() {
                    return (total, End::Error);
                }
                last.set(rt::now());
                buf.clear();
            }
            Err(_) => return (total, End::Error),
        }
    }
}
