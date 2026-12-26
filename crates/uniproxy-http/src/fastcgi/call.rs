//! One request to a FastCGI application, or to one that speaks uwsgi or SCGI, seen as an HTTP/1 connection.
//!
//! The exchange with a server is written once, for the canonical HTTP/1 form that the proxy
//! gives every request. So, as with HTTP/2 servers, a request goes in here in that form and
//! leaves as records, and the answer comes out in it: with its `Content-Length`, or chunked.
//!
//! A connection carries one request at a time (PHP-FPM can do no more) and is kept for the next
//! one when the application has said that it is done. With uwsgi and SCGI the answer has no wrapping, and ends
//! with the connection.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_buf::Buf;
use uniproxy_core::upstream::Upstream;
use uniproxy_fcgi::{CgiHead, Decoder, EndRequest, Event, FcgiError, Protocol, RequestId, Step, end_stdin, parse_app_head, parse_cgi_head, stdin_frames};
use uniproxy_h1::{BodyKind, ChunkedDecoder, Limits, Method, Status, expects_continue, is_hop_by_hop, parse_request, request_body};
use uniproxy_rt::{self as rt, AsyncStream};

use super::Asked;
use super::stderr::Stderr;
use crate::fields::Room;
use crate::head::{method_bytes, reason};
use crate::io::last_chunk;
use crate::server_conn::Refusal;

/// The most fields that the head of an answer may have.
const MAX_FIELDS: usize = 100;

/// How far the request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    Head,
    /// So many bytes of the body are to come.
    Body(u64),
    Done,
}

/// How the answer goes out in HTTP/1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// Its head has not come yet, or not all of it.
    Head,
    /// Body bytes as they are: the head has their number.
    Raw,
    Chunked,
    /// There is no body, whatever the application writes (HEAD, 204, 304).
    Silent,
    Done,
}

/// The answer on its way out.
struct Receiving {
    decoder: Decoder,
    /// Records as they came from the application.
    raw: Buf,
    /// So many bytes at the front of `raw` are body.
    piece: usize,
    /// The beginning of a head that came in more than one piece.
    head: Vec<u8>,
    form: Form,
    /// The application has closed its STDOUT; without records, it has begun to answer. The end of the
    /// connection is the end of the answer then.
    closed: bool,
    /// The application ended the request with `REQUEST_COMPLETE`.
    completed: bool,
    /// Text that comes before anything else: a head, a chunk's framing.
    text: Vec<u8>,
    text_at: usize,
    stderr: Stderr,
}

/// One request to an application.
pub(crate) struct Call {
    conn: Upstream,
    asked: Rc<Asked>,
    /// The largest head of an answer.
    max_head: usize,
    /// The request was a HEAD.
    head_request: Cell<bool>,
    sending: Cell<Sending>,
    /// The end of the connection is the only end that the answer has.
    ends_unsaid: Cell<bool>,
    /// Why the application was not asked at all.
    cannot_ask: Cell<Option<u16>>,
    receiving: RefCell<Receiving>,
}

fn bad(what: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl Call {
    pub(crate) fn new(conn: Upstream, asked: Rc<Asked>, max_head: usize) -> Call {
        let receiving = Receiving {
            decoder: Decoder::new(RequestId::ONE),
            raw: rt::buf_pool().get(),
            piece: 0,
            head: Vec::new(),
            form: Form::Head,
            closed: false,
            completed: false,
            text: Vec::new(),
            text_at: 0,
            stderr: Stderr::default(),
        };
        Call {
            conn,
            asked,
            max_head,
            head_request: Cell::new(false),
            sending: Cell::new(Sending::Head),
            ends_unsaid: Cell::new(false),
            cannot_ask: Cell::new(None),
            receiving: RefCell::new(receiving),
        }
    }

    pub(crate) fn transport(&self) -> &Upstream {
        &self.conn
    }

    /// See [`crate::server_conn::ServerConn::cannot_ask`].
    pub(crate) fn cannot_ask(&self) -> Option<u16> {
        self.cannot_ask.get()
    }

    /// Whether nobody can tell an answer that has come to its end from one whose application has died.
    pub(crate) fn ends_unsaid(&self) -> bool {
        self.ends_unsaid.get()
    }

    /// The connection for another request: this one went out whole, and the application has said
    /// that it is done with it.
    pub(crate) fn into_idle(self) -> Option<Upstream> {
        if self.asked.app.gateway.is_some() {
            return None;
        }
        let mut r = self.receiving.into_inner();
        let over = self.sending.get() == Sending::Done && r.is_over(&self.asked);
        (over && self.asked.app.keep_conn).then_some(self.conn)
    }

    /// The records for the next `bytes` of the request.
    fn records(&self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let (left, body) = match self.sending.get() {
            Sending::Head => self.open(bytes, out)?,
            Sending::Body(left) => (left, Cow::Borrowed(bytes)),
            Sending::Done => (0, Cow::Borrowed(bytes)),
        };
        let left = left.checked_sub(body.len() as u64).ok_or_else(|| bad("bytes after the end of the request"))?;
        if self.asked.app.gateway.is_some() {
            out.extend_from_slice(&body);
            self.sending.set(if left == 0 { Sending::Done } else { Sending::Body(left) });
            return Ok(());
        }
        for frame in stdin_frames(RequestId::ONE, body.len()) {
            out.extend_from_slice(&frame.header);
            out.extend_from_slice(&body[frame.body]);
            out.resize(out.len() + usize::from(frame.padding), 0);
        }
        if left == 0 && self.sending.get() != Sending::Done {
            end_stdin(out, RequestId::ONE);
        }
        self.sending.set(if left == 0 { Sending::Done } else { Sending::Body(left) });
        Ok(())
    }

    /// Begins the request with the head at the front of `bytes`. Gives the size of the body, and
    /// what is here of it.
    fn open<'b>(&self, bytes: &'b [u8], out: &mut Vec<u8>) -> io::Result<(u64, Cow<'b, [u8]>)> {
        let (mut fields, limits) = Room::for_own(bytes);
        let Ok(Status::Complete { value: req, head_len }) = parse_request(bytes, &limits, fields.get()) else {
            return Err(bad("the request head"));
        };
        let rest = &bytes[head_len..];
        let (length, body) = match request_body(&req).map_err(|_| bad("the request's framing"))? {
            BodyKind::None => (0, Cow::Borrowed(rest)),
            BodyKind::Length(n) => (n, Cow::Borrowed(rest)),
            // The application wants to know the size first: only a body that is here has one.
            _ => {
                let whole = unchunked(rest, limits)?;
                (whole.len() as u64, Cow::Owned(whole))
            }
        };
        // An application cannot say "100 Continue", so nobody would.
        let waits = expects_continue(req.headers);
        if waits && length > body.len() as u64 {
            self.receiving.borrow_mut().text.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        self.head_request.set(req.method == Method::Head);
        let headers: Vec<uniproxy_fcgi::Header<'_>> = req
            .headers
            .iter()
            .filter(|h| !(waits && h.name.eq_ignore_ascii_case(b"expect")))
            .map(|h| uniproxy_fcgi::Header { name: h.name, value: h.value })
            .collect();
        if let Err(e) = self.asked.write(out, method_bytes(&req.method), req.target, &headers, length) {
            self.cannot_ask.set(Some(if matches!(e, FcgiError::TooLarge) { 431 } else { 400 }));
            return Err(bad(e));
        }
        Ok((length, body))
    }
}

/// A chunked body that is here to its end, without the framing.
fn unchunked(mut bytes: &[u8], limits: Limits) -> io::Result<Vec<u8>> {
    let mut decoder = ChunkedDecoder::new(limits);
    let mut body = Vec::with_capacity(bytes.len());
    while !bytes.is_empty() {
        let step = decoder.decode(bytes).map_err(bad)?;
        body.extend_from_slice(&bytes[step.data.unwrap_or(0..0)]);
        bytes = &bytes[step.consumed..];
        match step.done {
            true if bytes.is_empty() => return Ok(body),
            true => return Err(bad("bytes after the end of the request")),
            false if step.consumed == 0 => break,
            false => {}
        }
    }
    Err(bad("a body without its size"))
}

impl Receiving {
    /// Moves what is here of the answer to `buf`, as much as fits. `None`: all that came is used
    /// up; `Some(0)`: the answer has ended.
    fn take(&mut self, buf: &mut Buf, call: &Call) -> io::Result<Option<usize>> {
        let before = buf.len();
        loop {
            self.text_at += buf.append(&self.text[self.text_at..]);
            if self.text_at < self.text.len() {
                break;
            }
            self.text.clear();
            self.text_at = 0;
            if self.piece > 0 {
                // A buffer that is all body moves without a copy.
                if self.form == Form::Raw && buf.is_empty() && self.raw.len() == self.piece && buf.capacity() == self.raw.capacity() {
                    std::mem::swap(buf, &mut self.raw);
                    self.raw.clear();
                    self.piece = 0;
                    return Ok(Some(buf.len()));
                }
                let n = buf.append(&self.raw.as_slice()[..self.piece]);
                self.raw.advance(n);
                self.piece -= n;
                if self.piece > 0 {
                    break;
                }
                if self.form == Form::Chunked {
                    self.text.extend_from_slice(b"\r\n");
                    continue;
                }
            }
            if self.form == Form::Done || !self.step(call)? {
                break;
            }
        }
        let n = buf.len() - before;
        Ok((n > 0 || (self.form == Form::Done && self.text.is_empty())).then_some(n))
    }

    /// Reads the next thing that the application has said. `false`: nothing more is here.
    fn step(&mut self, call: &Call) -> io::Result<bool> {
        let app = &call.asked.app;
        let step = match app.gateway {
            None => self.decoder.decode(self.raw.as_slice()).map_err(bad)?,
            Some(_) => {
                let all = self.raw.len();
                self.closed |= all > 0;
                Step { consumed: all, event: (all > 0).then_some(Event::Stdout(0..all)) }
            }
        };
        let mut used = step.consumed;
        match step.event {
            None => {
                self.raw.advance(used);
                return Ok(false);
            }
            Some(Event::Stdout(at)) => match self.form {
                Form::Head => {
                    let size = at.len();
                    // What of this piece belongs to the head: all of it, unless the head ends here.
                    let of_head = self.head(at.clone(), call)?.unwrap_or(size);
                    if self.form != Form::Silent {
                        used = at.start + of_head;
                        self.begin(size - of_head);
                    }
                }
                Form::Silent => {}
                _ => {
                    used = at.start;
                    self.begin(at.len());
                }
            },
            Some(Event::Stderr(at)) if app.log_stderr => self.stderr.add(&app.name, &self.raw.as_slice()[at]),
            Some(Event::StdoutClosed) => self.closed = true,
            Some(Event::End(EndRequest { protocol, .. })) => {
                self.stderr.end(&app.name);
                match protocol {
                    Protocol::RequestComplete => {
                        self.completed = true;
                        self.finish()?;
                    }
                    Protocol::Overloaded | Protocol::CantMultiplexConn if self.form == Form::Head && self.head.is_empty() => {
                        return Err(io::Error::other(Refusal));
                    }
                    other => return Err(bad(format!("the application gave the request up: {other:?}"))),
                }
            }
            Some(Event::Stderr(_) | Event::StderrClosed | Event::Management(_)) => {}
        }
        self.raw.advance(used);
        Ok(true)
    }

    /// `size` bytes of the body are next in `raw`.
    fn begin(&mut self, size: usize) {
        self.piece = size;
        if self.form == Form::Chunked && size > 0 {
            self.text.extend_from_slice(format!("{size:x}\r\n").as_bytes());
        }
    }

    /// Reads the head on with the piece `at` of `raw`. When it is complete, says how much of the
    /// piece belongs to it.
    fn head(&mut self, at: std::ops::Range<usize>, call: &Call) -> io::Result<Option<usize>> {
        let piece = &self.raw.as_slice()[at];
        let had = self.head.len();
        let so_far = match had {
            0 => piece,
            _ => {
                self.head.extend_from_slice(piece);
                &self.head
            }
        };
        let mut fields = [uniproxy_fcgi::Header::default(); MAX_FIELDS];
        let is_plain = call.asked.app.gateway.is_some();
        let parse = if is_plain { parse_app_head } else { parse_cgi_head };
        match parse(so_far, call.max_head, &mut fields).map_err(bad)? {
            uniproxy_fcgi::Status::Complete { value, head_len } => {
                let is_chunked = is_plain && comes_in_chunks(&value)?;
                self.form = answer_head(&value, call.head_request.get(), is_chunked, &mut self.text);
                call.ends_unsaid.set(is_plain && self.form == Form::Chunked);
                Ok(Some(head_len - had))
            }
            uniproxy_fcgi::Status::Partial => {
                if had == 0 {
                    self.head.extend_from_slice(piece);
                }
                Ok(None)
            }
        }
    }

    /// The application has written all of its answer.
    fn finish(&mut self) -> io::Result<()> {
        match self.form {
            Form::Head => return Err(bad("the application ended without an answer")),
            Form::Chunked => last_chunk(std::iter::empty(), &mut self.text),
            Form::Raw | Form::Silent | Form::Done => {}
        }
        self.form = Form::Done;
        Ok(())
    }

    /// Whether the application has ended the request, and nothing is left of it on the connection.
    /// What it wrote beyond the size that it gave does not count.
    fn is_over(&mut self, asked: &Asked) -> bool {
        self.raw.advance(self.piece);
        loop {
            let Ok(step) = self.decoder.decode(self.raw.as_slice()) else { return false };
            match &step.event {
                Some(Event::Stderr(at)) if asked.app.log_stderr => {
                    self.stderr.add(&asked.app.name, &self.raw.as_slice()[at.clone()]);
                }
                Some(Event::End(EndRequest { protocol: Protocol::RequestComplete, .. })) => {
                    self.completed = true;
                }
                Some(Event::End(_)) => {
                    self.stderr.end(&asked.app.name);
                    return false;
                }
                _ => {}
            }
            self.raw.advance(step.consumed);
            if step.event.is_none() {
                self.stderr.end(&asked.app.name);
                return self.completed && self.decoder.is_done() && self.raw.is_empty();
            }
        }
    }
}

/// Whether the application has put its body into chunks, as some do for a server of HTTP. Then the chunks go
/// on as they are, and are checked like those of any server.
fn comes_in_chunks(head: &CgiHead<'_, '_>) -> io::Result<bool> {
    let of = |name: &'static [u8]| head.headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name));
    let mut codings = of(b"transfer-encoding");
    match (codings.next(), codings.next()) {
        (None, _) => Ok(false),
        (Some(only), None) if only.value.eq_ignore_ascii_case(b"chunked") && of(b"content-length").next().is_none() => Ok(true),
        _ => Err(bad("the framing of the answer")),
    }
}

/// Writes the head of an answer in its HTTP/1 form and says how the body follows. The framing is
/// ours, so the fields about a connection are left out.
fn answer_head(head: &CgiHead<'_, '_>, head_request: bool, is_chunked: bool, out: &mut Vec<u8>) -> Form {
    let mut line = |parts: &[&[u8]]| {
        parts.iter().for_each(|p| out.extend_from_slice(p));
        out.extend_from_slice(b"\r\n");
    };
    let text = if head.reason.is_empty() { reason(head.status).as_bytes() } else { head.reason };
    line(&[b"HTTP/1.1 ", head.status.to_string().as_bytes(), b" ", text]);
    for h in head.headers.iter().filter(|h| !is_hop_by_hop(h.name)) {
        line(&[h.name, b": ", h.value]);
    }
    let has = |name: &[u8]| head.headers.iter().any(|h| h.name.eq_ignore_ascii_case(name));
    if !has(b"date") {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        line(&[b"date: ", uniproxy_time::http_date(now as i64).as_bytes()]);
    }
    let form = match head.status {
        204 | 304 => Form::Silent,
        _ if head_request => Form::Silent,
        _ if has(b"content-length") => Form::Raw,
        _ => {
            line(&[b"transfer-encoding: chunked"]);
            if is_chunked { Form::Raw } else { Form::Chunked }
        }
    };
    line(&[]);
    form
}

impl AsyncStream for Call {
    async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        if buf.spare_mut().is_empty() {
            return (Err(io::ErrorKind::InvalidInput.into()), buf);
        }
        loop {
            let taken = self.receiving.borrow_mut().take(&mut buf, self);
            match taken {
                Ok(Some(n)) => return (Ok(n), buf),
                Err(e) => return (Err(e), buf),
                Ok(None) => {}
            }
            let mut raw = std::mem::replace(&mut self.receiving.borrow_mut().raw, Buf::from_vec(Vec::new()));
            raw.clear();
            if raw.capacity() == 0 {
                raw = rt::buf_pool().get(); // the last wait was given up
            }
            let (got, raw) = self.conn.recv(raw).await;
            let mut r = self.receiving.borrow_mut();
            r.raw = raw;
            let ended = match got {
                Ok(0) if r.closed => r.finish(),
                Ok(0) => Err(io::ErrorKind::ConnectionReset.into()),
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            };
            if let Err(e) = ended {
                return (Err(e), buf);
            }
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        let mut out = Vec::with_capacity(buf.len() + 1024);
        if let Err(e) = self.records(buf.as_slice(), &mut out) {
            return (Err(e), buf);
        }
        if out.is_empty() {
            return (Ok(()), buf);
        }
        let (sent, _) = self.conn.send_all(Buf::from_vec(out)).await;
        (sent, buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        Ok(()) // a request ends by its framing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end_record(protocol: u8) -> Vec<u8> {
        vec![1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, protocol, 0, 0, 0]
    }

    #[test]
    fn is_over_rejects_non_complete_end_request_status() {
        let app = std::sync::Arc::new(super::super::App::for_test());
        let asked = Asked::for_test(app);
        for (protocol, want) in [(0u8, true), (1, false), (2, false), (3, false), (9, false)] {
            let mut r = Receiving {
                decoder: Decoder::new(RequestId::ONE),
                raw: Buf::from_vec(end_record(protocol)),
                piece: 0,
                head: Vec::new(),
                form: Form::Raw,
                closed: true,
                completed: false,
                text: Vec::new(),
                text_at: 0,
                stderr: Stderr::default(),
            };
            assert_eq!(r.is_over(&asked), want, "protocol status {protocol}");
        }
    }
}
