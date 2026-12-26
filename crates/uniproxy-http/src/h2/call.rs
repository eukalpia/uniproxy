//! One request on a shared HTTP/2 connection to a server, seen as an HTTP/1 connection.
//!
//! The exchange with a server is written once, for the canonical HTTP/1 form that the proxy
//! gives every request. So the bytes of a request go in here in that form and leave as HEADERS
//! and DATA, and a response comes out in it: with its `Content-Length`, or chunked, with its
//! trailers. Retries, timeouts, response rules, the cache and compression need not know.
//!
//! The way back into text is safe: the state machine refuses fields with line breaks or other
//! characters that mean something in HTTP/1, and the parser that reads the result refuses the
//! rest (RFC 9113 10.3).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::upstream::Upstream;
use uniproxy_h1::{BodyKind, ChunkedDecoder, Limits, Status, is_hop_by_hop, parse_request, request_body};
use uniproxy_h2conn::{ErrorCode, Fields, SendError};
use uniproxy_rt::{self as rt, AsyncStream};

use super::link::{End, Link};
use super::origin::Origin;
use crate::ctx::Usage;
use crate::fields::Room;
use crate::head::{method_bytes, reason};
use crate::io::last_chunk;
use crate::mux::Inbox;
use crate::server_conn::Refusal;
use crate::websocket::accept_of;

/// A request that waited this long on a connection without a sign of life makes it suspect.
const SILENCE: Duration = Duration::from_secs(1);

/// What a server has sent on one stream.
#[derive(Default)]
pub(super) struct Reply {
    pub inbox: Inbox,
    /// Response heads: interim ones, then the final one, with whether it ends the stream.
    pub heads: RefCell<VecDeque<(Fields, bool)>>,
    pub over: Cell<Option<End>>,
}

impl Reply {
    /// Nothing more will come, and nothing more can be sent.
    pub fn end(&self, why: End) {
        self.over.set(Some(why));
        self.inbox.arrived.notify();
        self.inbox.writable.notify();
    }
}

/// Where the request is in its HTTP/1 form.
enum Sending {
    Head,
    Length(u64),
    Chunked(ChunkedDecoder),
    /// Another protocol, until the end of the connection.
    Raw,
    /// Everything has been sent, or the stream could not be opened (the answer says so).
    Done,
}

/// The body bytes in a piece of a request.
#[derive(Default)]
struct Unframed {
    parts: Vec<Range<usize>>,
    /// The trailers, when these are the last bytes.
    last: Option<Fields>,
}

/// Where the response is in its HTTP/1 form.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Head,
    /// Body bytes as they are.
    Raw,
    Chunked,
    Done,
}

/// What the request is, as far as it matters for reading its response.
enum Asks {
    Content,
    Head,
    /// Extended CONNECT (RFC 8441), with the proof that a client of HTTP/1.1 gets, if it has sent
    /// a key.
    WebSocket { accept: Option<String> },
}

/// The response on its way out.
struct Receiving {
    form: Form,
    /// Text that comes before anything else: a head, a chunk's framing.
    text: Vec<u8>,
    text_at: usize,
    /// The piece of the body that is being handed out.
    piece: Vec<u8>,
    piece_at: usize,
}

/// One request to a server.
pub(crate) struct Call {
    link: Rc<Link<Origin>>,
    /// The stream, once the request head has been sent.
    id: Cell<Option<u32>>,
    opened: Cell<Instant>,
    asks: RefCell<Asks>,
    reply: Rc<Reply>,
    sending: RefCell<Sending>,
    receiving: RefCell<Receiving>,
}

impl Call {
    /// A call on `link`, which has promised it a stream.
    pub(super) fn new(link: Rc<Link<Origin>>) -> Call {
        Call {
            link,
            id: Cell::new(None),
            opened: Cell::new(rt::now()),
            asks: RefCell::new(Asks::Content),
            reply: Rc::default(),
            sending: RefCell::new(Sending::Head),
            receiving: RefCell::new(Receiving { form: Form::Head, text: Vec::new(), text_at: 0, piece: Vec::new(), piece_at: 0 }),
        }
    }

    /// Whether the server takes a WebSocket on this stream. `None`: it does not say, within
    /// `limit`.
    pub(super) async fn takes_websocket(&self, limit: Duration) -> Option<bool> {
        super::origin::takes_websocket(&self.link, limit).await
    }

    /// The request that will be written asks for a WebSocket, and goes out as extended CONNECT.
    pub(super) fn is_websocket(&mut self) {
        self.asks.replace(Asks::WebSocket { accept: None });
    }

    /// The connection underneath.
    pub(crate) fn transport(&self) -> &Upstream {
        &self.link.side.io
    }

    /// How many streams the connection may have, by the word of the server and by ours.
    pub(crate) fn streams_limit(&self) -> u32 {
        self.link.conn.borrow().streams_limit()
    }

    pub(crate) fn usage(&self) -> Usage {
        Usage { stream: self.id.get().unwrap_or(0), streams: self.link.served(), glitches: self.link.glitches() }
    }

    /// Nothing more comes of the answer.
    fn has_ended(&self) -> bool {
        self.reply.inbox.has_ended() || self.reply.over.get().is_some()
    }

    /// Whether there is something behind the body, or may be.
    pub(crate) fn goes_on(&self) -> bool {
        !self.has_ended() || self.reply.inbox.has_trailers()
    }

    /// Waits for the end of the answer, whose body has been read, and gives the trailers.
    pub(crate) async fn trailers(&self) -> Fields {
        while !self.has_ended() {
            self.reply.inbox.arrived.wait().await;
        }
        self.reply.inbox.take_trailers()
    }

    /// The code that the server has broken off the request with, if it did.
    pub(crate) fn reset_code(&self) -> Option<u64> {
        self.reply.inbox.reset_code()
    }

    /// Opens the stream with the request head at the front of `buf`.
    fn open(&self, buf: &mut Buf) -> io::Result<()> {
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_string());
        let (mut parsed, limits) = Room::for_own(buf.as_slice());
        let Ok(Status::Complete { value: req, head_len }) = parse_request(buf.as_slice(), &limits, parsed.get()) else {
            return Err(bad("the request head"));
        };
        let body = request_body(&req).map_err(|_| bad("the request's framing"))?;

        let websocket = matches!(*self.asks.borrow(), Asks::WebSocket { .. });
        let https = self.link.side.io.tls().is_some();
        let mut names: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(req.headers.len());
        let mut authority: &[u8] = b"";
        for h in req.headers {
            if h.name.eq_ignore_ascii_case(b"host") {
                authority = h.value;
            } else if websocket && h.name.eq_ignore_ascii_case(b"sec-websocket-key") {
                // HTTP/2 has no need of it: the answer to it is ours to give.
                let accept = std::str::from_utf8(h.value).ok().map(accept_of);
                self.asks.replace(Asks::WebSocket { accept });
            } else if !is_hop_by_hop(h.name) {
                names.push((h.name.to_ascii_lowercase(), h.value));
            }
        }
        let mut fields: Vec<(&[u8], &[u8])> = Vec::with_capacity(names.len() + 5);
        if websocket {
            fields.extend([(&b":method"[..], &b"CONNECT"[..]), (b":protocol", b"websocket")]);
        } else {
            fields.push((b":method", method_bytes(&req.method)));
        }
        fields.push((b":scheme", if https { b"https" } else { b"http" }));
        fields.push((b":path", req.target));
        if !authority.is_empty() {
            fields.push((b":authority", authority));
        }
        fields.extend(names.iter().map(|(n, v)| (n.as_slice(), *v)));
        if !websocket {
            // We take trailers, whether or not the client does; gRPC servers insist on it.
            fields.push((b"te", b"trailers"));
        }

        let bodyless = !websocket && matches!(body, BodyKind::None | BodyKind::Length(0));
        let opened = self.link.conn.borrow_mut().open(&fields, bodyless);
        self.link.flush_soon();
        if req.method == uniproxy_h1::Method::Head {
            self.asks.replace(Asks::Head);
        }
        self.sending.replace(match body {
            _ if websocket => Sending::Raw,
            _ if bodyless => Sending::Done,
            BodyKind::Length(n) => Sending::Length(n),
            // The trailers are as many as any fields of a message may be, not as many as its head has.
            _ => Sending::Chunked(ChunkedDecoder::keeping_trailers(Limits { max_headers: self.link.side.max_fields, ..limits })),
        });
        buf.advance(head_len);
        match opened {
            Ok(id) => {
                self.id.set(Some(id));
                self.opened.set(rt::now());
                self.link.side.redeem();
                self.link.register(id, self.reply.clone());
                Ok(())
            }
            // The connection has begun to close since it was chosen.
            Err(SendError::Closed | SendError::NoCapacity) => {
                self.reply.end(End::Refused);
                self.sending.replace(Sending::Done);
                Ok(())
            }
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidInput, e)),
        }
    }

    /// The request is on its way, or something else has become of the connection meanwhile.
    pub fn is_asked(&self) -> bool {
        self.id.get().is_some() || self.reply.over.get().is_some()
    }

    async fn write(&self, buf: &mut Buf) -> io::Result<()> {
        if matches!(*self.sending.borrow(), Sending::Head) {
            self.open(buf)?;
        }
        let Some(id) = self.id.get() else { return Ok(()) }; // refused: reading the answer tells
        let Unframed { parts, last } = self.unframe(buf.as_slice())?;
        let bytes = buf.as_slice();
        let ends = matches!(last, Some(ref t) if t.is_empty());
        for (i, part) in parts.iter().enumerate() {
            self.data(id, &bytes[part.clone()], ends && i + 1 == parts.len()).await?;
        }
        match last {
            Some(trailers) if !trailers.is_empty() => {
                let fields: Vec<(&[u8], &[u8])> = trailers.iter().collect();
                self.link.conn.borrow_mut().send_headers(id, &fields, true).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                self.link.flush_soon();
            }
            Some(_) if parts.is_empty() => self.data(id, b"", true).await?,
            _ => {}
        }
        Ok(())
    }

    /// Finds the body in `bytes`, and moves on in the request.
    fn unframe(&self, bytes: &[u8]) -> io::Result<Unframed> {
        let mut sending = self.sending.borrow_mut();
        let Unframed { mut parts, mut last } = Unframed::default();
        let mut pos = 0;
        match &mut *sending {
            Sending::Length(left) => {
                pos = bytes.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                if pos > 0 {
                    parts.push(0..pos);
                }
                *left -= pos as u64;
                if *left == 0 {
                    last = Some(Fields::new());
                }
            }
            Sending::Chunked(dec) => {
                while pos < bytes.len() && last.is_none() {
                    let d = dec.decode(&bytes[pos..]).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    if let Some(r) = d.data.filter(|r| !r.is_empty()) {
                        parts.push(pos + r.start..pos + r.end);
                    }
                    pos += d.consumed;
                    if d.done {
                        let mut trailers = Fields::new();
                        dec.trailers().for_each(|h| trailers.push_lower(h.name, h.value));
                        last = Some(trailers);
                    }
                }
            }
            Sending::Raw if bytes.is_empty() => {}
            Sending::Raw => {
                pos = bytes.len();
                parts.push(0..pos);
            }
            Sending::Head | Sending::Done => {}
        }
        if pos < bytes.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bytes after the end of the request"));
        }
        if last.is_some() {
            *sending = Sending::Done;
        }
        Ok(Unframed { parts, last })
    }

    /// Sends body bytes as the server's window allows. How long that may take is the caller's
    /// business.
    async fn data(&self, id: u32, mut data: &[u8], end: bool) -> io::Result<()> {
        loop {
            let sent = self.link.conn.borrow_mut().send_data(id, data, end).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            self.link.flush_soon();
            if sent == data.len() {
                return Ok(());
            }
            data = &data[sent..];
            self.reply.inbox.writable.wait().await;
        }
    }

    /// Moves what is here of the response to `buf`, as much as fits. `None`: nothing is here;
    /// `Some(0)`: the response has ended.
    fn take(&self, buf: &mut Buf) -> Option<usize> {
        let inbox = &self.reply.inbox;
        let mut r = self.receiving.borrow_mut();
        let r = &mut *r;
        let before = buf.len();
        loop {
            r.text_at += buf.append(&r.text[r.text_at..]);
            if r.text_at < r.text.len() {
                break;
            }
            r.text.clear();
            r.text_at = 0;
            if !r.piece.is_empty() {
                r.piece_at += buf.append(&r.piece[r.piece_at..]);
                if r.piece_at < r.piece.len() {
                    break;
                }
                self.done_with(r.piece.len());
                r.piece = Vec::new();
                r.piece_at = 0;
                if r.form == Form::Chunked {
                    r.text.extend_from_slice(b"\r\n");
                    continue;
                }
            }
            match r.form {
                Form::Done => break,
                Form::Head => match self.reply.heads.borrow_mut().pop_front() {
                    Some((fields, end)) => r.form = response_head(&fields, end, &self.asks.borrow(), &mut r.text),
                    None => break,
                },
                Form::Raw | Form::Chunked => match inbox.pop() {
                    // A whole piece moves without a copy.
                    Some(piece) if r.form == Form::Raw && buf.is_empty() => {
                        self.done_with(piece.len());
                        *buf = Buf::from_vec(piece);
                        return Some(buf.len());
                    }
                    Some(piece) => {
                        if r.form == Form::Chunked {
                            r.text.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                        }
                        r.piece = piece;
                    }
                    None if inbox.has_ended() => {
                        if r.form == Form::Chunked {
                            let trailers = inbox.take_trailers();
                            last_chunk(trailers.iter(), &mut r.text);
                        }
                        r.form = Form::Done;
                    }
                    None => break,
                },
            }
        }
        let n = buf.len() - before;
        (n > 0 || (r.form == Form::Done && r.text.is_empty())).then_some(n)
    }

    /// `n` bytes of the body have been handed out: the server may send as many more.
    fn done_with(&self, n: usize) {
        if let Some(id) = self.id.get() {
            self.link.consumed(id, &self.reply.inbox, n);
        }
    }
}

/// Writes a response head in its HTTP/1 form and says how what follows it is framed.
fn response_head(fields: &Fields, end: bool, asks: &Asks, out: &mut Vec<u8>) -> Form {
    let status = fields.get(b":status").unwrap_or(b"502");
    let code = status.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0')); // three digits, checked
    if let Asks::WebSocket { accept } = asks
        && (200..300).contains(&code)
    {
        switched(fields, accept.as_deref(), out);
        return Form::Raw;
    }
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status);
    out.push(b' ');
    out.extend_from_slice(reason(code).as_bytes());
    out.extend_from_slice(b"\r\n");
    let mut has_length = false;
    for (name, value) in fields.iter().filter(|(n, _)| !n.starts_with(b":")) {
        has_length |= name == b"content-length";
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    let form = match code {
        100..=199 => Form::Head,
        204 | 304 => Form::Raw,
        _ if has_length || matches!(asks, Asks::Head) => Form::Raw,
        _ if end => {
            out.extend_from_slice(b"content-length: 0\r\n");
            Form::Raw
        }
        _ => {
            out.extend_from_slice(b"transfer-encoding: chunked\r\n");
            Form::Chunked
        }
    };
    out.extend_from_slice(b"\r\n");
    form
}

/// Writes the answer of HTTP/1.1 to a WebSocket that the server has taken.
fn switched(fields: &Fields, accept: Option<&str>, out: &mut Vec<u8>) {
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n");
    let ours = |n: &[u8]| n.starts_with(b":") || n == b"content-length" || n == b"sec-websocket-accept";
    let theirs = fields.iter().filter(|(n, _)| !ours(n));
    for (name, value) in theirs.chain(accept.map(|a| (&b"sec-websocket-accept"[..], a.as_bytes()))) {
        for part in [name, b": ", value, b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    out.extend_from_slice(b"\r\n");
}

impl AsyncStream for Call {
    async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        loop {
            if let Some(n) = self.take(&mut buf) {
                return (Ok(n), buf);
            }
            match self.reply.over.get() {
                None => self.reply.inbox.arrived.wait().await,
                Some(End::Refused) => return (Err(io::Error::other(Refusal)), buf),
                Some(End::Lost) => return (Err(io::ErrorKind::ConnectionReset.into()), buf),
                // Not a lost connection: the server has seen the request and gave it up.
                Some(End::Reset(code)) => return (Err(io::Error::other(format!("the server reset the request: {code:?}"))), buf),
            }
        }
    }

    async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
        let sent = self.write(&mut buf).await;
        (sent, buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        let raw = matches!(*self.sending.borrow(), Sending::Raw);
        match self.id.get().filter(|_| raw) {
            Some(id) => {
                self.sending.replace(Sending::Done);
                self.data(id, b"", true).await
            }
            None => Ok(()), // a request ends by its framing
        }
    }
}

impl Drop for Call {
    /// Gives the stream back. A server that is still at work on it is told to stop.
    fn drop(&mut self) {
        let Some(id) = self.id.get() else {
            self.link.side.redeem();
            return super::origin::left(&self.link);
        };
        self.link.unregister(id);
        let _ = self.link.conn.borrow_mut().send_reset(id, ErrorCode::CANCEL);
        self.link.flush_soon();
        // Nothing at all has come for a while: the connection may be dead, and the next request
        // should not find that out the same way.
        let since = self.opened.get();
        if self.link.last_read() < since && rt::now().saturating_duration_since(since) >= SILENCE {
            super::origin::retire(&self.link);
        }
        super::origin::left(&self.link);
    }
}
