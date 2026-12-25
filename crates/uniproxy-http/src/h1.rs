//! HTTP/1 clients: a connection's requests in a keep-alive loop. [`turn`] is one of them, and
//! [`ends`] the client's two sides of an exchange.

mod ends;
mod turn;

use std::cell::Cell;
use std::rc::Rc;
use std::time::Instant;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use self::turn::{After, Line, Taken, Turn};
use crate::access_log::{self, LogLine, Reached};
use crate::client_conn::{ClientConn, Speaks};
use crate::exchange::Exchange;
use crate::io::{self, HeadError, read_head_from, send_bytes};
use crate::service::Worker;
use crate::timeline::Arrival;

/// Bodies stream through a buffer of at least this size, and small messages up to it go out in
/// one write with their head.
const STREAM_BUF: usize = 16 * 1024;

/// Serves the requests of one connection until it ends. `early`: what has been read from it.
pub(crate) async fn serve_connection<C: AsyncStream + 'static>(client: C, early: Option<Buf>, conn: ClientConn, w: &Rc<Worker>) {
    let counted = Counted::open(w, &conn);
    let opts = &w.svc.opts;
    let leaving = client.leaving();
    let mut l = Line { client, conn: Rc::new(conn), w, leaving, buf: early, last_server: None };
    // When the last request was over.
    let mut last: Option<Instant> = None;
    // Its requests, counted.
    let mut stream = 0u64;
    loop {
        let first = last.is_none();
        stream += 1;
        // Between requests a connection keeps no buffer.
        l.buf = l.buf.take().filter(|b| !b.is_empty());
        let limit = if first { opts.head_timeout } else { opts.keepalive_timeout };
        let began = Cell::new(None);
        let read = read_head_from(&l.client, &mut l.buf, opts.max_head, limit, &began).await;
        let mut came = Arrival::new(w, &l.conn, stream, last, began.get().unwrap_or_else(rt::now), None);
        let head_len = match read {
            Ok(n) => n,
            Err(HeadError::Closed | HeadError::Io(_)) => return,
            Err(HeadError::Timeout { started: false }) if !first => return,
            Err(e) => {
                // (Boxed below: a connection that rests would carry the state of it.)
                let (status, term) = match e {
                    HeadError::TooLarge => (431, "PR"),
                    HeadError::Truncated => (400, "CR"),
                    _ => (408, "cR"),
                };
                let page = w.svc.errors.generated(None, status, &[], true);
                let sent = l.buf.as_ref().map_or(0, Buf::len);
                let line = w.log.as_ref().filter(|_| sent > 0).map(|_| LogLine::unread());
                let mut ex = Exchange::new(sent);
                ex.answered(&page);
                ex.term = term;
                let nowhere = Reached { site: None, route: None };
                access_log::finished(w, &l.conn, nowhere, line.as_ref(), &mut ex, None, &came);
                let tell = async {
                    if term != "CR" && send_bytes(&l.client, page, opts.write_timeout).await.is_ok() {
                        io::linger(&l.client).await;
                    }
                };
                return Box::pin(tell).await;
            }
        };
        came.read = Some(rt::now());
        // h2c with prior knowledge: the HTTP/2 preface instead of a request line.
        if first && w.svc.opts.h2_enabled && crate::h2::is_preface(l.buf.as_ref().expect("buffer").as_slice()) {
            drop(counted);
            let Line { client, conn, buf, .. } = l;
            let conn = ClientConn { speaks: Speaks::Http2, ..Rc::unwrap_or_clone(conn) };
            Box::pin(crate::h2::serve_h2(client, buf.expect("buffer"), conn, w.clone())).await;
            return;
        }
        l.conn.session.count_request();
        let after = match Turn::take(&mut l, head_len, came) {
            Taken::Over(after) => after,
            Taken::Waits(turn) => Box::pin(turn.go_on(&mut l)).await,
        };
        let now = rt::now();
        last = Some(now);
        l.conn.session.rests(now);
        // A connection ends only after an answer that says so: the client may have sent its next
        // request already. That holds for a graceful shutdown (the next answer says it), and a
        // loop that lags ends none at all: the clients would only come back, which costs more.
        match after {
            After::Next => {}
            After::End { unread: true } => return Box::pin(io::linger(&l.client)).await,
            After::End { unread: false } | After::Gone => return,
        }
    }
}

/// A client connection counted in the statistics while it is open.
pub(crate) struct Counted {
    w: Rc<Worker>,
    frontend: uniproxy_stats::FrontendId,
}

impl Counted {
    pub(crate) fn open(w: &Rc<Worker>, conn: &ClientConn) -> Counted {
        let frontend = w.frontend(conn);
        w.stats.frontend(frontend).connection_opened(w.svc.stats.now_ms());
        Counted { w: w.clone(), frontend }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.w.stats.frontend(self.frontend).connection_closed();
    }
}
