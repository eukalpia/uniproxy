//! HTTP/2 connections of clients: their timers, and a task for every request.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_h2conn::{Connection, ErrorCode, HeaderField};
use uniproxy_rt::{self as rt, AsyncStream, JoinHandle};

use super::link::{End, Inbox, Link, Side};
use super::request;
use crate::client_conn::ClientConn;
use crate::h1::Counted;
use crate::service::Worker;

/// Our side of a client's connection.
pub(super) struct Serving {
    pub w: Rc<Worker>,
    pub conn: Rc<ClientConn>,
    /// The number of the server this connection used last (`prefer_last_server`).
    pub last_server: Cell<Option<u64>>,
    /// When the last request came.
    pub last_request: Cell<Option<Instant>>,
}

/// A stream while its request is being served.
#[derive(Default)]
pub(super) struct Served {
    pub inbox: Inbox,
    pub task: Cell<Option<JoinHandle>>,
}

impl Side for Serving {
    type Stream = Served;

    fn inbox(stream: &Served) -> &Inbox {
        &stream.inbox
    }

    fn head(link: &Rc<Link<Self>>, id: u32, headers: Vec<HeaderField>, end: bool) {
        request::start(link, id, headers, end);
    }

    /// Nobody waits for the response any more: the task ends wherever it is.
    fn ended(stream: &Served, _: End) {
        if let Some(task) = stream.task.take() {
            task.abort();
        }
    }
}

/// Serves one HTTP/2 connection. `first` holds bytes already read (h2c preface).
pub(crate) async fn serve_h2<C: AsyncStream + 'static>(client: C, first: Buf, conn: ClientConn, w: Rc<Worker>) {
    let _counted = Counted::open(&w, &conn);
    let (epoch, write_timeout) = (w.svc.epoch, w.svc.opts.write_timeout);
    let settings = w.svc.opts.h2.clone();
    let side = Serving { w, conn: Rc::new(conn), last_server: Cell::new(None), last_request: Cell::new(None) };
    let link = Link::new(Connection::server(settings), side, epoch);
    // When others need its place, the client hears that none of its requests is lost.
    let ends = Rc::downgrade(&link);
    link.side.conn.session.on_farewell(move || {
        if let Some(link) = ends.upgrade() {
            link.conn.borrow_mut().last_words();
            link.stop();
        }
    });
    let ticker = rt::spawn(tick(link.clone()));
    link.run(Rc::new(client), first, write_timeout).await;
    ticker.abort();
}

/// Connection timers: the SETTINGS ACK timeout (inside `Connection::tick`) and the keep-alive
/// idle timeout when no stream is open.
async fn tick(link: Rc<Link<Serving>>) {
    let opts = &link.side.w.svc.opts;
    let mut without_streams = None;
    while !link.is_closed() {
        rt::sleep(Duration::from_millis(500)).await;
        let now_ms = link.now_ms();
        let failed = link.conn.borrow_mut().tick(now_ms).is_err();
        let unused = link.open_streams() == 0;
        let rested = if unused {
            let since = link.last_read().max(*without_streams.get_or_insert_with(rt::now));
            link.side.conn.session.rests(since); // until the next request counts itself
            rt::now().saturating_duration_since(since)
        } else {
            without_streams = None;
            Duration::ZERO
        };
        let stopping = link.side.conn.session.stops(opts.close_spread);
        let idle = unused && rested >= opts.keepalive_timeout;
        if failed || idle || (stopping && unused) {
            link.conn.borrow_mut().last_words();
            link.stop();
            return;
        }
        if stopping {
            // Requests on their way are finished first.
            link.conn.borrow_mut().go_away(ErrorCode::NO_ERROR);
        }
        link.flush_soon();
    }
}

/// True when `b` starts with the HTTP/2 connection preface (h2c prior knowledge).
pub(crate) fn is_preface(b: &[u8]) -> bool {
    const P: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    b.len() >= 16 && P.starts_with(&b[..b.len().min(P.len())])
}
