//! Bidirectional byte forwarding between two connected sockets.
//!
//! Both directions run concurrently inside one future. EOF in one direction is
//! propagated as a half-close (`shutdown_write`) to the other side, and forwarding goes
//! on in the remaining direction until it ends too. The connection is idle when no byte
//! moved in either direction for as long as an end that something is expected of may be
//! silent: a long download with a silent client is not idle, unless the configuration says that it is.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_config::model::{TcpClientTimeouts, TcpTimeouts, Timeouts};
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream, Flow, Over, Stage, TcpStream};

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
    /// What the server said at first was not to reach the client ([`pipe_after`]).
    Refused,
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
    /// What goes to this end does not count as a word of it (HAProxy `option independent-streams`): one that
    /// always answers is known to be gone although the system still takes what is for it.
    pub client_alone: bool,
    pub server_alone: bool,
}

impl Patience {
    /// Another limit for both ends. Those of half-closed connections stay, unless they are longer.
    pub fn with(self, both: Duration) -> Patience {
        Patience { client: both, server: both, client_fin: self.client_fin.min(both), server_fin: self.server_fin.min(both), ..self }
    }
}

impl From<Duration> for Patience {
    fn from(all: Duration) -> Patience {
        Patience { client: all, server: all, client_fin: all, server_fin: all, client_alone: false, server_alone: false }
    }
}

impl Patience {
    /// A TCP connection: the client's limits from the listener, the server's from its pool.
    pub fn of_tcp(client: &TcpClientTimeouts, pool: &TcpTimeouts) -> Patience {
        let c = client.client.unwrap_or(client.idle);
        Patience {
            client: c,
            server: pool.idle,
            client_fin: client.client_fin.unwrap_or(c),
            server_fin: pool.server_fin.unwrap_or(pool.idle),
            client_alone: client.client_independent,
            server_alone: pool.server_independent,
        }
    }
}

/// Of a tunnel (WebSocket), where `tunnel` counts for both ends.
impl From<&Timeouts> for Patience {
    fn from(t: &Timeouts) -> Patience {
        let client = t.tunnel.or(t.client).unwrap_or(t.idle);
        let server = t.tunnel.unwrap_or(t.idle);
        Patience {
            client,
            server,
            client_fin: t.client_fin.unwrap_or(client),
            server_fin: t.server_fin.unwrap_or(server),
            client_alone: t.client_independent,
            server_alone: t.server_independent,
        }
    }
}

/// How often the bytes of a tunnel are counted that nobody is woken for.
const COUNTED: Duration = Duration::from_secs(1);

/// The two directions.
struct Course {
    up: Rc<Flow>,
    down: Rc<Flow>,
}

impl Course {
    /// When the silence is too long, and whose silence that is.
    fn ends(&self, p: &Patience) -> (Instant, End) {
        let (up, down) = (self.up.stage(), self.down.stage());
        let client = if down == OVER { p.client_fin } else { p.client };
        let server = if up == OVER { p.server_fin } else { p.server };
        let of_server = down == Stage::Source || up == Stage::Sink;
        let of_client = up == Stage::Source || down == Stage::Sink;
        let last = self.up.last().max(self.down.last());
        let mut ends = match of_server && !(of_client && client <= server) {
            true => (last + server, End::ServerIdle),
            false => (last + client, End::ClientIdle),
        };
        for (alone, flow, limit, end) in [(p.client_alone, &self.up, client, End::ClientIdle), (p.server_alone, &self.down, server, End::ServerIdle)] {
            if alone && flow.stage() == Stage::Source && flow.heard() + limit < ends.0 {
                ends = (flow.heard() + limit, end);
            }
        }
        ends
    }

    /// Whether it is told when something moves.
    fn tells(&self, tells: bool) {
        self.up.tells(tells);
        self.down.tells(tells);
    }
}

const OVER: Stage = Stage::Over(Over::End);

/// Tells `count` about the bytes that have moved since it was told last.
struct Counted<'a, C: Fn(Way, u64)> {
    course: &'a Course,
    told: [Cell<u64>; 2],
    count: C,
}

impl<C: Fn(Way, u64)> Counted<'_, C> {
    /// Whether there were any.
    fn news(&self) -> bool {
        let flows = [(Way::Up, &self.course.up), (Way::Down, &self.course.down)];
        let mut any = false;
        for ((way, flow), told) in flows.into_iter().zip(&self.told) {
            let n = flow.moved() - told.replace(flow.moved());
            if n > 0 {
                (self.count)(way, n);
                any = true;
            }
        }
        any
    }
}

/// Also when the tunnel is given up in the middle.
impl<C: Fn(Way, u64)> Drop for Counted<'_, C> {
    fn drop(&mut self) {
        self.news();
    }
}

/// Forwards `client` ⇄ `server` until both sides close, one fails, or the pair is idle.
/// `count` is told about all bytes: as they come, or once a second. The caller closes both sockets
/// afterwards (by dropping them).
pub async fn pipe<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, patience: impl Into<Patience>, count: impl Fn(Way, u64)) -> Stats {
    pipe_at(client, server, patience, &Pace::default(), count).await
}

/// [`pipe`] under the bandwidth limits of `pace`.
pub async fn pipe_at<A: AsyncStream, B: AsyncStream>(client: &A, server: &B, patience: impl Into<Patience>, pace: &Pace, count: impl Fn(Way, u64)) -> Stats {
    pipe_after(client, server, patience, pace, async |_: &Flow| None, count).await
}

/// [`pipe_at`], where `first` deals with what the server sends at first, and tells the flow of it.
/// Meanwhile the client is served as ever: it may be that the server says nothing before it has heard the
/// client. `Some`: the tunnel ends with that.
pub async fn pipe_after<A: AsyncStream, B: AsyncStream>(
    client: &A,
    server: &B,
    patience: impl Into<Patience>,
    pace: &Pace,
    first: impl AsyncFnOnce(&Flow) -> Option<End>,
    count: impl Fn(Way, u64),
) -> Stats {
    let patience = patience.into();
    let course = Course { up: Rc::new(rt::flow()), down: Rc::new(rt::flow()) };
    let counted = Counted { course: &course, told: Default::default(), count };
    let mut up = pin!(one_way(client, server, [End::ClientLost, End::ServerLost], &course.up, (pace, Way::Up)));
    let mut down = pin!(async {
        match first(&course.down).await {
            Some(end) => end,
            None => one_way(server, client, [End::ServerLost, End::ClientLost], &course.down, (pace, Way::Down)).await,
        }
    });
    // Where the event loop does the work, this task is told of the first bytes after a silence, and counts
    // once a second until the next one.
    let alone = client.as_tcp().is_some() && server.as_tcp().is_some();
    course.tells(alone);
    let (mut next_count, mut heard) = (None, false);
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
        heard |= counted.news();
        match (up_res, down_res) {
            (Some(End::Closed), Some(End::Closed)) => return Poll::Ready(End::Closed),
            (Some(lost), _) | (_, Some(lost)) if lost != End::Closed => return Poll::Ready(lost),
            _ => {}
        }
        if alone && heard && next_count.is_none() {
            course.tells(false);
            next_count = Some(rt::now() + COUNTED);
        }
        loop {
            let (idle, _) = course.ends(&patience);
            let at = next_count.map_or(idle, |count: Instant| count.min(idle));
            if at < set_for {
                (set_for, timer) = (at, rt::sleep_until(at));
            }
            if Pin::new(&mut timer).poll(cx).is_pending() {
                return Poll::Pending;
            }
            let now = Instant::now();
            let (idle, end) = course.ends(&patience);
            if idle <= now {
                return Poll::Ready(end);
            }
            if next_count.is_some_and(|count| count <= now) {
                let goes_on = std::mem::take(&mut heard);
                course.tells(!goes_on);
                next_count = goes_on.then(|| now + COUNTED);
            }
            let at = next_count.map_or(idle, |count| count.min(idle));
            (set_for, timer) = (at, rt::sleep_until(at));
        }
    })
    .await;
    Stats { up: course.up.moved(), down: course.down.moved(), end }
}

/// Passes on what comes `from` → `to` until its end, and then half-closes `to`. Returns `Closed`, or
/// which of the two is `lost`.
async fn one_way<F: AsyncStream, T: AsyncStream>(from: &F, to: &T, [from_lost, to_lost]: [End; 2], flow: &Rc<Flow>, (pace, way): (&Pace, Way)) -> End {
    let over = match (from.as_tcp(), to.as_tcp()) {
        (Some(from), Some(to)) if !pace.limits(way) => loop {
            match from.serve(to, flow).await {
                // Boxed: most tunnels carry little at a time.
                Over::Much => {
                    if let Some(over) = Box::pin(much(from, to, flow)).await {
                        break over;
                    }
                }
                over => break over,
            }
        },
        _ => copy(from, to, flow, (pace, way)).await,
    };
    flow.set_stage(OVER);
    match over {
        // An end that we have made ourselves is not the end of what the peer had to say.
        Over::End if from.is_cut() => from_lost,
        Over::End => match to.shutdown_write().await {
            // Not connected: it has closed as well, which the other direction finds out.
            Err(e) if e.kind() != ErrorKind::NotConnected => to_lost,
            _ => End::Closed,
        },
        Over::SinkLost => to_lost,
        Over::SourceLost | Over::Much => from_lost,
    }
}

/// Less than this at a time is not much,
const LITTLE: usize = 8 * 1024;
/// when it happens as often one after the other: what is large comes in pieces, and the last one may be
/// small.
const OFTEN: u32 = 4;

/// The part of [`one_way`] for what comes in large pieces: through a pipe of the system, which copies
/// nothing, or else in large buffers. `None`: not much comes any more.
async fn much(from: &TcpStream, to: &TcpStream, flow: &Flow) -> Option<Over> {
    let came = |n| {
        flow.came(n, rt::now());
        flow.set_stage(Stage::Sink);
    };
    let mut pipe = rt::pipe();
    let mut works = false;
    let mut little = 0;
    let mut goes_out = |n| {
        little = if n < LITTLE { little + 1 } else { 0 };
        little == OFTEN
    };
    while let Some(p) = &mut pipe {
        flow.set_stage(Stage::Source);
        let n = match from.fill(p, rt::PIPE_MOST).await {
            Ok(0) => return Some(Over::End),
            Ok(n) => n,
            Err(e) if !works && rt::lacks_pipes(&e) => {
                rt::give_up_pipes();
                pipe = None;
                continue;
            }
            Err(_) => return Some(Over::SourceLost),
        };
        works = true;
        came(n);
        while p.holds() > 0 {
            if !matches!(to.drain(p).await, Ok(n) if n > 0) {
                return Some(Over::SinkLost);
            }
            flow.moves(rt::now());
        }
        if goes_out(n) {
            return None;
        }
    }
    let mut buf = rt::large_buf().unwrap_or_else(|| rt::buf_pool().get());
    loop {
        flow.set_stage(Stage::Source);
        let (got, b) = from.recv(buf).await;
        buf = b;
        let n = match got {
            Ok(0) => return Some(Over::End),
            Ok(n) => n,
            Err(_) => return Some(Over::SourceLost),
        };
        came(n);
        let (sent, b) = to.send_all(buf).await;
        buf = b;
        if sent.is_err() {
            return Some(Over::SinkLost);
        }
        flow.moves(rt::now());
        buf.clear();
        if goes_out(n) {
            return None;
        }
    }
}

/// The part of [`one_way`] for streams that are more than a socket, and for limited ones.
async fn copy<F: AsyncStream, T: AsyncStream>(from: &F, to: &T, flow: &Flow, (pace, way): (&Pace, Way)) -> Over {
    // The other direction may wait for its turn, which is later than now.
    let moves = |at: Instant| flow.moves(at);
    let mut buf = rt::buf_pool().get();
    loop {
        flow.set_stage(Stage::Source);
        let (r, b) = from.recv(buf).await;
        buf = b;
        let n = match r {
            Ok(0) => return Over::End,
            Ok(n) => n,
            Err(_) => return Over::SourceLost,
        };
        flow.set_stage(Stage::Sink);
        flow.came(n, rt::now());
        let filled = buf.spare_mut().is_empty();
        while pace.limits(way) && !buf.is_empty() {
            let n = pace.some(way, buf.len(), moves).await;
            if n == buf.len() {
                break;
            }
            let piece = Buf::from_vec(buf.as_slice()[..n].to_vec());
            buf.advance(n);
            if to.send_all(piece).await.0.is_err() {
                return Over::SinkLost;
            }
            moves(rt::now());
        }
        let (r, b) = to.send_all(buf).await;
        buf = b;
        if r.is_err() {
            return Over::SinkLost;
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
}
