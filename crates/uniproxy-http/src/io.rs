//! Reading message heads and forwarding bodies over owned buffers.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_h1::{BodyKind, ChunkedDecoder, H1Error, Limits};
use uniproxy_rt::{self as rt, AsyncStream};

use crate::exchange::Coding;


/// The longest silence allowed while bytes are being passed on, and how fast they may go.
#[derive(Clone, Copy)]
pub struct Idle<'a> {
    /// Of the one they come from, and of the one they go to.
    from: Duration,
    to: Duration,
    /// When something last moved, for an exchange that goes both ways at once: a long upload
    /// with a silent server is not idle, and neither is a long answer to a silent client.
    moved: Option<&'a Cell<Instant>>,
    /// The bandwidth limits of the exchange, and which way these bytes go.
    pace: Option<(&'a Pace, Way)>,
}

impl From<Duration> for Idle<'_> {
    fn from(limit: Duration) -> Self {
        Idle::between(limit, limit)
    }
}

impl<'a> Idle<'a> {
    /// `from` may be silent so long when it has to send something, and `to` when it has to take
    /// something.
    pub fn between(from: Duration, to: Duration) -> Idle<'a> {
        Idle { from, to, moved: None, pace: None }
    }

    /// Counts from the last movement of any wait that shares `moved`, unless it is to count `alone`.
    pub fn sharing(self, moved: &'a Cell<Instant>, alone: bool) -> Idle<'a> {
        Idle { moved: (!alone).then_some(moved), ..self }
    }

    /// The same, with other limits where there are any.
    pub fn or(self, from: Option<Duration>, to: Option<Duration>) -> Idle<'a> {
        Idle { from: from.unwrap_or(self.from), to: to.unwrap_or(self.to), ..self }
    }

    /// Under those limits of `pace` that are for bytes going this `way`.
    pub fn at(self, pace: &'a Pace, way: Way) -> Idle<'a> {
        Idle { pace: Some((pace, way)), ..self }
    }

    /// Without bandwidth limits, for what is not a body.
    pub fn at_once(self) -> Idle<'a> {
        Idle { pace: None, ..self }
    }

    pub fn is_limited(self) -> bool {
        self.pace.is_some_and(|(pace, way)| pace.limits(way))
    }

    /// Waits until some of `have` bytes may go, and says how many. Nobody is silent meanwhile.
    pub async fn turn(self, have: usize) -> usize {
        let Some((pace, way)) = self.pace else { return have };
        pace.some(way, have, |begin| self.moves(begin)).await
    }

    /// Notes a movement. The other direction may be waiting for its turn, which is later.
    fn moves(self, at: Instant) {
        if let Some(moved) = self.moved {
            moved.set(moved.get().max(at));
        }
    }

    /// Runs one read, giving up after the allowed silence. It is taken pinned, because its state
    /// is large: one that is handed on from function to function is copied by each, and kept twice.
    pub async fn read<F: Future>(self, f: Pin<&mut F>) -> Result<F::Output, rt::Elapsed> {
        self.run(self.from, f).await
    }

    /// The same with one write.
    pub async fn write<F: Future>(self, f: Pin<&mut F>) -> Result<F::Output, rt::Elapsed> {
        self.run(self.to, f).await
    }

    async fn run<F: Future>(self, limit: Duration, mut f: Pin<&mut F>) -> Result<F::Output, rt::Elapsed> {
        let Some(moved) = self.moved else { return rt::timeout(limit, f).await };
        let started = Instant::now();
        loop {
            let deadline = started.max(moved.get()) + limit;
            let mut timer = pin!(rt::sleep_until(deadline));
            let done = poll_fn(|cx| match f.as_mut().poll(cx) {
                Poll::Ready(v) => Poll::Ready(Some(v)),
                Poll::Pending => timer.as_mut().poll(cx).map(|()| None),
            })
            .await;
            match done {
                Some(v) => {
                    self.moves(Instant::now());
                    return Ok(v);
                }
                None if started.max(moved.get()) + limit <= Instant::now() => return Err(rt::Elapsed),
                None => {} // the other direction has moved in the meantime
            }
        }
    }
}

/// Why reading a head stopped without one.
#[derive(Debug)]
pub enum HeadError {
    /// The peer closed (or reset) before sending anything: a normal end of keep-alive.
    Closed,
    /// The peer closed in the middle of a head.
    Truncated,
    /// Nothing complete arrived in time. `started` tells whether any byte came.
    Timeout { started: bool },
    /// The head does not fit in the limit.
    TooLarge,
    Io(io::Error),
}

/// Grows `buf` from `conn` until it holds a complete head (`\r\n\r\n`), a bare LF shows
/// up (the parser then reports the error), or the limit is hit.
///
/// The search resumes where the previous one stopped, so a client sending one byte at a
/// time costs O(n), not O(n²) (the parser itself always rescans from the start).
/// Returns the length of the head (up to and including the blank line).
pub async fn read_head<S: AsyncStream>(
    conn: &S,
    buf: &mut Option<Buf>,
    max_head: usize,
    limit: Duration,
) -> Result<usize, HeadError> {
    let began = Cell::new(None);
    let head = rt::timeout(limit, pin!(head_from(conn, buf, max_head, &began))).await;
    // The buffer is taken by the read that was cut off, so `began` is what tells.
    head.unwrap_or_else(|_| Err(HeadError::Timeout { started: began.get().is_some() }))
}

/// A client that sends nothing for longer than this rests.
const SOON: Duration = Duration::from_secs(1);

/// [`read_head`] from a client who may take their time: `first` for the first byte to come, and `whole` from
/// there to the end of the head (`None`: `first` is for all of it). `None`: nothing has come for a while, and
/// `buf` is gone. Else `began` is set when the first byte is there.
pub async fn read_head_soon<S: AsyncStream>(
    conn: &S,
    buf: &mut Option<Buf>,
    max_head: usize,
    (first, whole): (Duration, Option<Duration>),
    began: &Cell<Option<Instant>>,
    timer: &mut rt::Timer,
) -> Result<Option<usize>, HeadError> {
    // One timer is enough for a head that comes in one piece. It ends no later than the time for a head
    // that has begun at once.
    let soon = first.min(whole.unwrap_or(first)).min(SOON);
    let mut head = pin!(head_from(conn, buf, max_head, began));
    if let Ok(read) = timer.timeout(soon, head.as_mut()).await {
        return read.map(Some);
    }
    match began.get() {
        None if first > soon => Ok(None),
        None => Err(HeadError::Timeout { started: false }),
        Some(at) => {
            let late = |_| Err(HeadError::Timeout { started: true });
            let left = whole.map_or(first - soon, |whole| (at + whole).saturating_duration_since(rt::now()));
            timer.timeout(left, head).await.unwrap_or_else(late).map(Some)
        }
    }
}

/// [`read_head`] without a limit of its own.
pub async fn head<S: AsyncStream>(conn: &S, buf: &mut Option<Buf>, max_head: usize) -> Result<usize, HeadError> {
    head_from(conn, buf, max_head, &Cell::new(None)).await
}

async fn head_from<S: AsyncStream>(conn: &S, buf: &mut Option<Buf>, max_head: usize, began: &Cell<Option<Instant>>) -> Result<usize, HeadError> {
    let mut scanned = 0usize;
    if buf.as_ref().is_some_and(|b| !b.is_empty()) {
        began.set(Some(rt::now()));
    }
    if let Some(n) = buf.as_ref().and_then(|b| find_head_end(b.as_slice(), &mut scanned)) {
        return Ok(n);
    }
    loop {
        let mut b = buf.take().unwrap_or_else(|| rt::small_buf_pool().get());
        if b.spare_mut().is_empty() {
            b.compact();
        }
        if b.spare_mut().is_empty() && b.capacity() < max_head {
            // The head outgrew a small buffer: move it into a full-size one.
            b = grow(b, max_head);
        }
        if b.len() >= max_head || b.spare_mut().is_empty() {
            *buf = Some(b);
            return Err(HeadError::TooLarge);
        }
        let started = !b.is_empty();
        let (r, b) = conn.recv(b).await;
        *buf = Some(b);
        match r {
            Ok(0) if started => return Err(HeadError::Truncated),
            Ok(0) => return Err(HeadError::Closed),
            Ok(_) if !started => began.set(Some(rt::now())),
            Ok(_) => {}
            Err(e) if !started && is_disconnect(&e) => return Err(HeadError::Closed),
            Err(e) => return Err(HeadError::Io(e)),
        }
        let data = buf.as_ref().expect("buffer").as_slice();
        if let Some(n) = find_head_end(data, &mut scanned) {
            return Ok(n);
        }
        if data.len() >= max_head {
            return Err(HeadError::TooLarge);
        }
    }
}

/// A buffer of at least `min` capacity (pooled when it fits) holding `b`'s data.
pub fn grow(b: Buf, min: usize) -> Buf {
    let mut big = rt::buf_pool().get();
    if big.capacity() < min {
        big = Buf::from_vec(vec![0u8; min]);
        big.clear();
    }
    let n = b.len();
    big.spare_mut()[..n].copy_from_slice(b.as_slice());
    big.commit(n);
    big
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe)
}

/// Finds the end of the head in `data`, resuming at `*scanned`. Also stops at a bare LF
/// so the parser can reject it right away instead of waiting for the timeout.
pub fn find_head_end(data: &[u8], scanned: &mut usize) -> Option<usize> {
    // SIMD (memchr picks SSE2/AVX2/NEON at run time): jump from LF to LF instead of testing
    // every byte; only an LF needs a closer look.
    let start = scanned.saturating_sub(3);
    for off in memchr::memchr_iter(b'\n', &data[start..]) {
        let i = start + off;
        if i == 0 || data[i - 1] != b'\r' {
            *scanned = data.len();
            return Some(i + 1); // bare LF: let the parser produce the error
        }
        if i >= 3 && &data[i - 3..=i] == b"\r\n\r\n" {
            return Some(i + 1);
        }
    }
    *scanned = data.len();
    None
}

/// The byte-by-byte reference of [`find_head_end`] (tests compare the two).
#[doc(hidden)]
pub fn find_head_end_scalar(data: &[u8], scanned: &mut usize) -> Option<usize> {
    let start = scanned.saturating_sub(3);
    for i in start..data.len() {
        if data[i] == b'\n' {
            if i == 0 || data[i - 1] != b'\r' {
                *scanned = data.len();
                return Some(i + 1);
            }
            if i >= 3 && &data[i - 3..=i] == b"\r\n\r\n" {
                return Some(i + 1);
            }
        }
    }
    *scanned = data.len();
    None
}

/// Error while forwarding a body.
#[derive(Debug)]
pub enum BodyError {
    /// The sending side closed or failed before the body ended.
    Source,
    /// The receiving side failed.
    Sink,
    /// The receiving side stopped reading.
    SinkTimeout,
    /// Malformed chunked framing.
    Framing(H1Error),
    /// It is not compressed as its head says.
    Coding,
    /// More than the allowed body size.
    TooLarge,
    Timeout,
}

/// How a message body is passed on.
pub struct BodyLimits<'a> {
    /// Limits on chunked framing, the trailers included.
    pub framing: &'a Limits,
    /// The largest body, where no length is declared.
    pub max: Option<u64>,
    pub idle: Idle<'a>,
    /// Pass trailer fields on (those that may be: see `last_chunk`): the receiver asked for them.
    pub trailers: bool,
}

impl BodyLimits<'_> {
    /// A decoder that keeps the trailers when they are wanted.
    pub(crate) fn decoder(&self) -> ChunkedDecoder {
        if self.trailers { ChunkedDecoder::keeping_trailers(*self.framing) } else { ChunkedDecoder::new(*self.framing) }
    }
}

/// Adds the last chunk to `out`, with those trailer fields that may be passed on.
pub(crate) fn last_chunk<'a>(trailers: impl Iterator<Item = (&'a [u8], &'a [u8])>, out: &mut Vec<u8>) {
    out.extend_from_slice(b"0\r\n");
    for (name, value) in trailers.filter(|(n, _)| !uniproxy_h1::is_forbidden_trailer(n)) {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

/// Why sending a whole buffer to a peer did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Failed before writing a single byte of the buffer.
    NothingSent,
    /// Failed after at least one byte was written.
    Partial,
    Timeout,
}

/// Sends all of `buf` within `idle`: a peer that stops reading must not hold the sender
/// forever. Returns the buffer for reuse.
pub async fn send<T: AsyncStream>(to: &T, buf: Buf, idle: Idle<'_>) -> Result<Buf, BodyError> {
    send_checked(to, buf, idle).await.map_err(|e| match e {
        SendError::Timeout => BodyError::SinkTimeout,
        SendError::NothingSent | SendError::Partial => BodyError::Sink,
    })
}

/// Like [`send`], reporting whether any byte left `buf` before a write error.
pub async fn send_checked<T: AsyncStream>(to: &T, buf: Buf, idle: Idle<'_>) -> Result<Buf, SendError> {
    if idle.is_limited() {
        // Boxed: few exchanges are limited, and every one would carry the state of it.
        return Box::pin(send_in_turns(to, buf, idle)).await;
    }
    let total = buf.len();
    let sending = pin!(to.send_all(buf));
    sent_checked(idle.write(sending).await, total, false)
}

async fn send_in_turns<T: AsyncStream>(to: &T, mut buf: Buf, idle: Idle<'_>) -> Result<Buf, SendError> {
    let mut sent_any = false;
    while !buf.is_empty() {
        let n = idle.turn(buf.len()).await;
        if n == buf.len() {
            break;
        }
        let piece = Buf::from_vec(buf.as_slice()[..n].to_vec());
        buf.advance(n);
        sent_checked(idle.write(pin!(to.send_all(piece))).await, n, sent_any)?;
        sent_any = true;
    }
    let left = buf.len();
    sent_checked(idle.write(pin!(to.send_all(buf))).await, left, sent_any)
}

fn sent_checked(done: Result<(io::Result<()>, Buf), rt::Elapsed>, total: usize, sent_any: bool) -> Result<Buf, SendError> {
    match done {
        Ok((Ok(()), b)) => Ok(b),
        Ok((Err(_), rest)) if !sent_any && rest.len() == total => Err(SendError::NothingSent),
        Ok((Err(_), _)) => Err(SendError::Partial),
        Err(_) => Err(SendError::Timeout),
    }
}

/// Sees every body byte forwarded to the client (unframed), e.g. to store it in the cache.
pub type Tap<'a> = Option<&'a mut dyn FnMut(&[u8])>;

/// Sends the first `n` bytes of `buf` (and advances it). Copies only when `n` is less
/// than what `buf` holds; the common case moves the whole buffer.
async fn send_prefix<T: AsyncStream>(
    to: &T,
    buf: &mut Option<Buf>,
    n: usize,
    idle: Idle<'_>,
    tap: &mut Tap<'_>,
) -> Result<(), BodyError> {
    if let Some(t) = tap {
        t(&buf.as_ref().expect("buffer").as_slice()[..n]);
    }
    if n == 0 {
        return Ok(());
    }
    let b = buf.take().expect("buffer");
    if n == b.len() {
        let mut b = send(to, b, idle).await?;
        b.clear();
        *buf = Some(b);
        return Ok(());
    }
    let mut part = rt::buf_pool().get();
    let mut b = b;
    if n > part.capacity() {
        part = Buf::from_vec(b.as_slice()[..n].to_vec());
    } else {
        part.spare_mut()[..n].copy_from_slice(&b.as_slice()[..n]);
        part.commit(n);
    }
    b.advance(n);
    *buf = Some(b);
    send(to, part, idle).await.map(drop)
}

/// A larger buffer in the place of an empty one for the rest of a body, `left` bytes long.
/// Not when it fits, and not when too many exchanges have one.
pub(crate) fn widen(buf: &mut Option<Buf>, left: u64) {
    let b = buf.as_mut().expect("buffer");
    if b.is_empty()
        && b.capacity() < rt::LARGE_BUF_SIZE
        && left > b.capacity() as u64
        && let Some(large) = rt::large_buf()
    {
        *b = large;
    }
}

/// Whether the last read has filled `buf`: there was more to read.
pub(crate) fn is_full(buf: &mut Option<Buf>) -> bool {
    buf.as_mut().expect("buffer").spare_mut().is_empty()
}

/// Reads more from `from` into `buf`. Ok(false) on EOF.
async fn fill<F: AsyncStream>(from: &F, buf: &mut Option<Buf>) -> Result<bool, BodyError> {
    let mut b = buf.take().expect("buffer");
    if b.spare_mut().is_empty() {
        b.compact();
    }
    let (r, b) = from.recv(b).await;
    *buf = Some(b);
    match r {
        Ok(0) => Ok(false),
        Ok(_) => Ok(true),
        Err(_) => Err(BodyError::Source),
    }
}

/// What is shorter is copied sooner than a pipe is found for it.
pub(crate) const WORTH_A_PIPE: u64 = 32 * 1024;

/// Forwards the next `len` bytes without a copy of them. Returns how many are left, if that cannot be done
/// here.
async fn forward_through_pipe<F: AsyncStream, T: AsyncStream>(from: &F, to: &T, mut len: u64, idle: Idle<'_>) -> Result<u64, BodyError> {
    let whole = len;
    let Some(mut pipe) = rt::pipe() else { return Ok(len) };
    while len > 0 {
        let most = usize::try_from(len).unwrap_or(usize::MAX);
        match idle.read(pin!(from.fill(&mut pipe, most))).await {
            Err(_) => return Err(BodyError::Timeout),
            Ok(Ok(0)) => return Err(BodyError::Source),
            Ok(Ok(n)) => len -= n as u64,
            // It has not worked, and nothing is lost.
            Ok(Err(e)) if len == whole && rt::lacks_pipes(&e) => {
                rt::give_up_pipes();
                return Ok(len);
            }
            Ok(Err(_)) => return Err(BodyError::Source),
        }
        while pipe.holds() > 0 {
            match idle.write(pin!(to.drain(&mut pipe))).await {
                Err(_) => return Err(BodyError::SinkTimeout),
                Ok(Ok(n)) if n > 0 => {}
                Ok(_) => return Err(BodyError::Sink),
            }
        }
    }
    Ok(0)
}

/// Forwards exactly `len` body bytes: what `buf` already holds first, then from `from`.
/// Bytes beyond the body stay in `buf` (pipelined next message).
pub async fn forward_length<F: AsyncStream, T: AsyncStream>(
    from: &F,
    to: &T,
    buf: &mut Option<Buf>,
    mut len: u64,
    idle: Idle<'_>,
    mut tap: Tap<'_>,
) -> Result<(), BodyError> {
    while len > 0 {
        let have = buf.as_ref().expect("buffer").len() as u64;
        if have == 0 {
            if len >= WORTH_A_PIPE && tap.is_none() && !idle.is_limited() && from.takes_pipes() && to.takes_pipes() {
                // Boxed: few bodies are that large.
                len = Box::pin(forward_through_pipe(from, to, len, idle)).await?;
                if len == 0 {
                    return Ok(());
                }
            }
            widen(buf, len);
            match idle.read(pin!(fill(from, buf))).await {
                Err(_) => return Err(BodyError::Timeout),
                Ok(Ok(true)) => continue,
                Ok(Ok(false)) => return Err(BodyError::Source),
                Ok(Err(e)) => return Err(e),
            }
        }
        let n = have.min(len) as usize;
        send_prefix(to, buf, n, idle, &mut tap).await?;
        len -= n as u64;
    }
    Ok(())
}

/// Forwards a chunked body, validating it strictly with `ChunkedDecoder` and
/// **re-encoding** it canonically: lowercase hex sizes without leading zeros, no chunk
/// extensions, trailers dropped unless `how` wants them. Odd framing that two parsers might read differently
/// (extensions, huge or zero-padded sizes, whitespace) therefore never reaches the other
/// side — the same reason heads are re-serialized.
pub async fn forward_chunked<F: AsyncStream, T: AsyncStream>(
    from: &F,
    to: &T,
    buf: &mut Option<Buf>,
    how: &BodyLimits<'_>,
    mut tap: Tap<'_>,
) -> Result<(), BodyError> {
    let idle = how.idle;
    let mut dec = how.decoder();
    let mut body = 0u64;
    loop {
        let mut out = Vec::new();
        let mut done = false;
        {
            let b = buf.as_mut().expect("buffer");
            let data = b.as_slice();
            let mut consumed = 0usize;
            while consumed < data.len() {
                let d = dec.decode(&data[consumed..]).map_err(BodyError::Framing)?;
                if let Some(r) = &d.data
                    && r.end > r.start
                {
                    let chunk = &data[consumed + r.start..consumed + r.end];
                    if let Some(t) = &mut tap {
                        t(chunk);
                    }
                    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    out.extend_from_slice(chunk);
                    out.extend_from_slice(b"\r\n");
                    body += chunk.len() as u64;
                }
                consumed += d.consumed;
                if d.done {
                    done = true;
                    break;
                }
                if d.consumed == 0 {
                    break;
                }
            }
            b.advance(consumed);
        }
        let fast = is_full(buf);
        if how.max.is_some_and(|m| body > m) {
            return Err(BodyError::TooLarge);
        }
        if done {
            last_chunk(dec.trailers().map(|h| (h.name, h.value)), &mut out);
        }
        if !out.is_empty() {
            send(to, Buf::from_vec(out), idle).await?;
        }
        if done {
            return Ok(());
        }
        if fast {
            widen(buf, u64::MAX);
        }
        match idle.read(pin!(fill(from, buf))).await {
            Err(_) => return Err(BodyError::Timeout),
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Err(BodyError::Source),
            Ok(Err(e)) => return Err(e),
        }
    }
}

/// Forwards a response body in its original framing (`body`) through `enc`, written to
/// `to` chunked. Streaming bodies (chunked, until-close) are flushed after every read so a
/// slow stream is not held back by the compressor; a body of known length is not.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_encoded<F: AsyncStream, T: AsyncStream>(
    from: &F,
    to: &T,
    buf: &mut Option<Buf>,
    body: BodyKind,
    limits: &Limits,
    enc: &mut Coding,
    idle: Idle<'_>,
    mut tap: Tap<'_>,
) -> Result<(), BodyError> {
    let mut dec = ChunkedDecoder::new(*limits);
    let mut left = match body {
        BodyKind::Length(n) => n,
        _ => 0,
    };
    let streaming = matches!(body, BodyKind::Chunked | BodyKind::UntilClose);
    let mut eof = false;
    loop {
        let mut coded = Vec::new();
        let mut done = matches!(body, BodyKind::None) || (body == BodyKind::UntilClose && eof);
        {
            let b = buf.as_mut().expect("buffer");
            let data = b.as_slice();
            let consumed = match body {
                BodyKind::Length(_) => {
                    let n = (data.len() as u64).min(left) as usize;
                    enc.encode(&data[..n], &mut coded).map_err(|_| BodyError::Sink)?;
                    left -= n as u64;
                    done = left == 0;
                    n
                }
                BodyKind::UntilClose => {
                    enc.encode(data, &mut coded).map_err(|_| BodyError::Sink)?;
                    data.len()
                }
                BodyKind::Chunked => {
                    let mut consumed = 0usize;
                    while consumed < data.len() {
                        let d = dec.decode(&data[consumed..]).map_err(BodyError::Framing)?;
                        if let Some(r) = &d.data
                            && r.end > r.start
                        {
                            enc.encode(&data[consumed + r.start..consumed + r.end], &mut coded)
                                .map_err(|_| BodyError::Sink)?;
                        }
                        consumed += d.consumed;
                        if d.done {
                            done = true;
                            break;
                        }
                        if d.consumed == 0 {
                            break;
                        }
                    }
                    consumed
                }
                BodyKind::None => 0,
            };
            b.advance(consumed);
        }
        if done {
            enc.finish(&mut coded).map_err(|_| BodyError::Sink)?;
        } else if streaming {
            enc.flush(&mut coded).map_err(|_| BodyError::Sink)?;
        }
        let mut out = Vec::with_capacity(coded.len() + 16);
        if let Some(t) = &mut tap
            && !coded.is_empty()
        {
            t(&coded);
        }
        if !coded.is_empty() {
            out.extend_from_slice(format!("{:x}\r\n", coded.len()).as_bytes());
            out.extend_from_slice(&coded);
            out.extend_from_slice(b"\r\n");
        }
        if done {
            out.extend_from_slice(b"0\r\n\r\n");
        }
        if !out.is_empty() {
            send(to, Buf::from_vec(out), idle).await?;
        }
        if done {
            return Ok(());
        }
        match idle.read(pin!(fill(from, buf))).await {
            Err(_) => return Err(BodyError::Timeout),
            Ok(Ok(true)) => {}
            Ok(Ok(false)) if body == BodyKind::UntilClose => eof = true,
            Ok(Ok(false)) => return Err(BodyError::Source),
            Ok(Err(e)) => return Err(e),
        }
    }
}

/// What the framing of a body that is looked at may take beside it.
const MOST_FRAMING: usize = 64 * 1024;

/// Reads until `buf`, which holds a request head of `head_len` bytes, also holds the body or
/// `enough` bytes of it, and returns what is there of the body (unframed). `buf` keeps
/// everything, and grows with what arrives: a client that only announces a body costs nothing, and one
/// that frames single bytes with long chunk extensions or sends more than `max_body` is refused.
/// The work is linear in what arrives, however small the pieces.
#[allow(clippy::too_many_arguments)]
pub async fn peek_body<S: AsyncStream>(
    conn: &S,
    buf: &mut Option<Buf>,
    head_len: usize,
    body: BodyKind,
    enough: usize,
    max_body: Option<u64>,
    limits: &Limits,
    limit: Duration,
) -> Result<Vec<u8>, BodyError> {
    let max_wire = enough.saturating_mul(2).saturating_add(MOST_FRAMING);
    let read = async {
        // A read that is cut off takes its buffer with it. This one is empty then: what has come is in
        // `buf` already, and none of it is lost when the time is up.
        let mut piece = None;
        let mut dec = ChunkedDecoder::new(*limits);
        // Chunked: the data so far, and how far the framing has been read.
        let (mut data, mut pos) = (Vec::new(), head_len);
        let mut ended = false;
        loop {
            let all = buf.as_ref().expect("buffer").as_slice();
            match body {
                BodyKind::Length(n) => {
                    if max_body.is_some_and(|max| n > max) {
                        return Err(BodyError::TooLarge);
                    }
                    let here = n.min((all.len() - head_len) as u64) as usize;
                    if here as u64 == n || here >= enough {
                        return Ok(all[head_len..head_len + here].to_vec());
                    }
                }
                BodyKind::Chunked => {
                    while pos < all.len() {
                        let d = dec.decode(&all[pos..]).map_err(BodyError::Framing)?;
                        if let Some(r) = &d.data {
                            data.extend_from_slice(&all[pos + r.start..pos + r.end]);
                            if max_body.is_some_and(|max| data.len() as u64 > max) {
                                return Err(BodyError::TooLarge);
                            }
                        }
                        pos += d.consumed;
                        if d.done {
                            return Ok(data);
                        }
                        if d.consumed == 0 {
                            break;
                        }
                    }
                    if data.len() >= enough {
                        return Ok(data);
                    }
                    if all.len() - head_len > max_wire {
                        return Err(BodyError::Framing(H1Error::ChunkExtensionTooLong));
                    }
                }
                BodyKind::UntilClose => {
                    let body_len = all.len() - head_len;
                    if max_body.is_some_and(|max| body_len as u64 > max) {
                        return Err(BodyError::TooLarge);
                    }
                    if ended || body_len >= enough {
                        return Ok(all[head_len..].to_vec());
                    }
                }
                BodyKind::None => return Ok(Vec::new()),
            }
            piece.get_or_insert_with(|| rt::buf_pool().get());
            ended = !fill(conn, &mut piece).await?;
            if ended && body != BodyKind::UntilClose {
                return Err(BodyError::Source);
            }
            if let Some(p) = piece.as_mut() {
                add(buf, p.as_slice());
                p.clear();
            }
        }
    };
    rt::timeout(limit, read).await.unwrap_or(Err(BodyError::Timeout))
}

/// Puts `bytes` behind what `buf` holds, which grows for them.
pub(crate) fn add(buf: &mut Option<Buf>, bytes: &[u8]) {
    let mut b = buf.take().expect("buffer");
    if b.spare_mut().len() < bytes.len() {
        let bigger = b.capacity().max(1024).saturating_mul(2).max(b.len() + bytes.len());
        b = grow(b, bigger);
    }
    b.append(bytes);
    *buf = Some(b);
}

/// Reads a body of at most `max` bytes and throws it away; what follows it stays in `buf`.
/// False when it is longer, malformed, or does not come within `limit`.
pub async fn skip_body<S: AsyncStream>(conn: &S, buf: &mut Option<Buf>, body: BodyKind, max: u64, limits: &Limits, limit: Duration) -> bool {
    let skip = async {
        let mut dec = ChunkedDecoder::new(*limits);
        let mut skipped = 0;
        loop {
            let b = buf.as_mut().expect("buffer");
            match body {
                BodyKind::None | BodyKind::UntilClose => return true,
                BodyKind::Length(n) if n > max => return false,
                BodyKind::Length(n) => {
                    let here = (b.len() as u64).min(n - skipped);
                    b.advance(here as usize);
                    skipped += here;
                    if skipped == n {
                        return true;
                    }
                }
                BodyKind::Chunked => {
                    while !b.is_empty() {
                        let Ok(d) = dec.decode(b.as_slice()) else { return false };
                        b.advance(d.consumed);
                        skipped += d.consumed as u64;
                        if d.done {
                            return true;
                        }
                        if d.consumed == 0 {
                            break;
                        }
                    }
                    if skipped > max {
                        return false;
                    }
                }
            }
            if !matches!(fill(conn, buf).await, Ok(true)) {
                return false;
            }
        }
    };
    rt::timeout(limit, skip).await.unwrap_or(false)
}

/// Checks the chunked bytes already buffered (usually the whole body of a small request)
/// before any server is contacted, so malformed framing is answered with 400 without
/// bothering a server — what HAProxy does by parsing its buffer first.
pub fn chunked_prefix_ok(data: &[u8], limits: &Limits) -> bool {
    let mut dec = ChunkedDecoder::new(*limits);
    let mut pos = 0;
    while pos < data.len() {
        match dec.decode(&data[pos..]) {
            Err(_) => return false,
            Ok(d) if d.done => return true,
            Ok(d) if d.consumed == 0 => return true,
            Ok(d) => pos += d.consumed,
        }
    }
    true
}

/// The data of the chunked body at the front of `bytes`, and how many bytes it takes, if all
/// of it is there, it has at most `most` bytes, and no trailers follow it.
pub fn whole_chunked(bytes: &[u8], most: usize) -> Option<(Vec<u8>, usize)> {
    let mut dec = ChunkedDecoder::keeping_trailers(Limits::default());
    let (mut data, mut pos) = (Vec::new(), 0);
    while pos < bytes.len() {
        let d = dec.decode(&bytes[pos..]).ok()?;
        if let Some(r) = d.data {
            data.extend_from_slice(&bytes[pos + r.start..pos + r.end]);
        }
        pos += d.consumed;
        if data.len() > most {
            return None;
        }
        if d.done {
            return dec.trailers().next().is_none().then_some((data, pos));
        }
    }
    None
}

/// Forwards everything until `from` closes (response bodies without framing).
pub async fn forward_until_close<F: AsyncStream, T: AsyncStream>(
    from: &F,
    to: &T,
    buf: &mut Option<Buf>,
    idle: Idle<'_>,
    mut tap: Tap<'_>,
) -> Result<(), BodyError> {
    loop {
        let have = buf.as_ref().expect("buffer").len();
        if have > 0 {
            let fast = is_full(buf);
            send_prefix(to, buf, have, idle, &mut tap).await?;
            if fast {
                widen(buf, u64::MAX);
            }
        }
        match idle.read(pin!(fill(from, buf))).await {
            Err(_) => return Err(BodyError::Timeout),
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Ok(()),
            Ok(Err(e)) => return Err(e),
        }
    }
}

/// Sends a complete message (error page, redirect, cached response) within `limit`.
pub async fn send_bytes<T: AsyncStream>(to: &T, bytes: Vec<u8>, limit: Duration) -> Result<(), BodyError> {
    send(to, Buf::from_vec(bytes), limit.into()).await.map(drop)
}

/// How long a connection stays to let its last response arrive.
const LINGER: Duration = Duration::from_secs(5);

/// Ends a connection on which the client may still be sending. Closing a socket with unread
/// data resets it, and the reset destroys the response on its way: the client would see a
/// broken connection instead of its 413. So only our side is closed, and what still comes is
/// thrown away until the client closes too, for a few seconds at most.
pub async fn linger<S: AsyncStream>(conn: &S) {
    let drain = async {
        if conn.shutdown_write().await.is_err() {
            return;
        }
        let mut buf = rt::buf_pool().get();
        loop {
            buf.clear();
            let (r, b) = conn.recv(buf).await;
            buf = b;
            if !matches!(r, Ok(n) if n > 0) {
                return;
            }
        }
    };
    let _ = rt::timeout(LINGER, drain).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PartialSink {
        allow: usize,
    }

    impl AsyncStream for PartialSink {
        async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
            (Ok(0), buf)
        }
        async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
            let n = self.allow.min(buf.len());
            buf.advance(n);
            (Err(io::ErrorKind::BrokenPipe.into()), buf)
        }
        async fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn send_checked_distinguishes_zero_bytes_from_partial_write() {
        rt::block_on(async {
            let idle = Duration::from_secs(1).into();
            let err0 = send_checked(&PartialSink { allow: 0 }, Buf::from_vec(b"POST /".to_vec()), idle).await;
            assert_eq!(err0.unwrap_err(), SendError::NothingSent);
            let err1 = send_checked(&PartialSink { allow: 4 }, Buf::from_vec(b"POST /".to_vec()), idle).await;
            assert_eq!(err1.unwrap_err(), SendError::Partial);
        });
    }
}
