//! HTTP/2 connections of clients: a task for every request.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_h2conn::{Connection, ErrorCode, HeaderField};
use uniproxy_rt::{self as rt, AsyncStream, JoinHandle};

use super::link::{End, Link, Side};
use crate::client_conn::ClientConn;
use crate::h1::Counted;
use crate::mux::{Client, Cut, Held, Inbox, Request, Stream, attend};
use crate::service::Worker;

/// A stream while its request is being served.
#[derive(Default)]
pub(super) struct Served {
    inbox: Inbox,
    task: Cell<Option<JoinHandle>>,
}

impl Side for Client {
    type Stream = Served;

    fn inbox(stream: &Served) -> &Inbox {
        &stream.inbox
    }

    /// Starts serving a request in a task of its own; a reset of the stream ends the task.
    fn head(link: &Rc<Link<Self>>, id: u32, headers: Vec<HeaderField>, end: bool) {
        let Some(request) = Request::of(&link.side, id.into(), headers, end) else {
            let _ = link.conn.borrow_mut().send_reset(id, ErrorCode::PROTOCOL_ERROR);
            return;
        };
        let served = Rc::new(Served::default());
        if end {
            served.inbox.end();
        }
        link.register(id, served.clone());
        let (link, mine) = (link.clone(), served.clone());
        served.task.set(Some(rt::spawn(async move {
            request.serve(&link.side, Http2 { link: &link, id, inbox: &mine.inbox }).await;
            link.unregister(id);
            link.flush_soon();
        })));
    }

    fn heard(link: &Link<Self>) {
        link.side.heard_glitches(link.glitches());
    }

    /// Nobody waits for the response any more: the task ends wherever it is.
    fn ended(stream: &Served, _: End) {
        if let Some(task) = stream.task.take() {
            task.abort();
        }
    }
}

/// A stream of a client, for the task that serves its request.
#[derive(Clone, Copy)]
struct Http2<'a> {
    link: &'a Link<Client>,
    id: u32,
    inbox: &'a Inbox,
}

impl Stream for Http2<'_> {
    fn inbox(&self) -> &Inbox {
        self.inbox
    }

    fn consumed(&self, n: usize) {
        self.link.consumed(self.id, self.inbox, n);
    }

    fn send_fields(&self, fields: &[(&[u8], &[u8])], end: bool) -> Result<(), ()> {
        self.link.conn.borrow_mut().send_headers(self.id, fields, end).map_err(drop)?;
        self.link.flush_soon();
        Ok(())
    }

    fn offer(&self, data: &[u8], end: bool) -> Option<usize> {
        let sent = self.link.conn.borrow_mut().send_data(self.id, data, end).ok()?;
        self.link.flush_soon();
        Some(sent)
    }

    fn reset(&self, why: Cut) -> bool {
        let code = match why {
            Cut::Refused => ErrorCode::REFUSED_STREAM,
            Cut::Cancelled => ErrorCode::CANCEL,
            Cut::Failed => ErrorCode::INTERNAL_ERROR,
            Cut::NotNeeded => ErrorCode::NO_ERROR,
        };
        let done = self.link.conn.borrow_mut().send_reset(self.id, code).is_ok();
        self.link.flush_soon();
        done
    }
}

impl Held for Link<Client> {
    fn client(&self) -> &Client {
        &self.side
    }

    fn is_over(&self) -> bool {
        self.is_closed()
    }

    fn open_streams(&self) -> usize {
        self.conn.borrow().open_streams()
    }

    fn served(&self) -> usize {
        Link::served(self)
    }

    fn glitches(&self) -> u32 {
        Link::glitches(self)
    }

    /// A client that is asked for signs of life (`idle_ping`) does not keep its connection longer by
    /// answering.
    fn last_heard(&self) -> Instant {
        if self.is_asked() { self.side.conn.ready } else { self.last_read() }
    }

    fn next_tick(&self) -> Duration {
        Link::next_tick(self)
    }

    fn tick(&self) -> bool {
        Link::tick(self)
    }

    fn go_away(&self) {
        self.conn.borrow_mut().go_away(ErrorCode::NO_ERROR);
        self.flush_soon();
    }

    fn finish(&self) {
        self.conn.borrow_mut().last_words();
        self.stop();
    }
}

/// Serves one HTTP/2 connection. `first` holds bytes already read (h2c preface).
pub(crate) async fn serve_h2<C: AsyncStream + 'static>(client: C, first: Buf, conn: ClientConn, w: Rc<Worker>) {
    let _counted = Counted::open(&w, &conn);
    let (epoch, write_timeout) = (w.svc.epoch, w.svc.opts.write_timeout);
    let engine = Connection::server(w.svc.opts.h2.clone());
    let ping_every = conn.idle_ping;
    let link = Link::new(engine, Client::new(w, conn), epoch, ping_every);
    let timers = attend(&link);
    link.run(Rc::new(client), first, write_timeout).await;
    timers.abort();
}

/// True when `b` starts with the HTTP/2 connection preface (h2c prior knowledge).
pub(crate) fn is_preface(b: &[u8]) -> bool {
    const P: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    b.len() >= 16 && P.starts_with(&b[..b.len().min(P.len())])
}
