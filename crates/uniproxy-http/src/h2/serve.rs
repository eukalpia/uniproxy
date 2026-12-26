//! HTTP/2 connections of clients: a task for every request.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::H2Errors;
use uniproxy_h2conn::{Connection, ErrorCode, Fields};
use uniproxy_rt::{self as rt, AsyncStream, JoinHandle};

use super::elastic::Share;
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
    fn head(link: &Rc<Link<Self>>, id: u32, headers: Fields, end: bool) {
        let Some(request) = Request::of(&link.side, id.into(), &headers, end) else {
            Request::rejected(&link.side, id.into(), &headers, link.side.w.svc.opts.h2_log_errors == H2Errors::Stream);
            link.conn.borrow_mut().reject_stream(id, ErrorCode::PROTOCOL_ERROR);
            link.side.heard_glitches(link.glitches());
            link.flush_soon();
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
        // What the state machine has refused by itself: nothing else tells of it. (What ends the connection
        // is told in `failed`.)
        let news = link.glitches() > link.side.known_glitches() && !link.conn.borrow().is_closed();
        if news && link.side.w.svc.opts.h2_log_errors == H2Errors::Stream {
            Request::unread(&link.side);
        }
        link.side.heard_glitches(link.glitches());
    }

    fn forgives(&self) -> bool {
        Client::forgives(self)
    }

    fn failed(&self) {
        if self.w.svc.opts.h2_log_errors != H2Errors::None {
            Request::unread(self);
        }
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

    fn served(&self) -> usize {
        Link::served(self)
    }

    fn glitches(&self) -> u32 {
        Link::glitches(self)
    }

    fn is_behind(&self) -> bool {
        !self.conn.borrow().pending_output().is_empty()
    }

    fn next_tick(&self) -> Duration {
        Link::next_tick(self)
    }

    fn tick(&self) -> bool {
        if !Link::tick(self) {
            return false;
        }
        let limit = self.side.w.svc.opts.head_timeout.as_millis().min(u128::from(u64::MAX)) as u64;
        let stalled = self.conn.borrow().incomplete_head_since().is_some_and(|since| {
            self.now_ms().saturating_sub(since) >= limit
        });
        !stalled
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
    let mut settings = w.svc.opts.h2.clone();
    let share = Share::of(&w, settings.max_concurrent_streams);
    if let Some(share) = &share {
        settings.max_concurrent_streams = share.streams;
    }
    let engine = Connection::server(settings);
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use uniproxy_core::front_rules::Guest;
    use uniproxy_core::greeting::Ends;
    use uniproxy_core::sessions::Session;
    use uniproxy_h2conn::Settings;

    use super::*;
    use crate::{HttpOptions, HttpService};

    #[test]
    fn repeated_rejected_requests_count_glitches_and_close_connection() {
        rt::block_on(async {
            let config = uniproxy_config::from_yaml("sites: { a.test: { to: [\"127.0.0.1:1\"] } }", "test.yaml").unwrap();
            let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
            let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
            let worker = Rc::new(Worker::new(svc, 0, None));
            let peer: SocketAddr = ([127, 0, 0, 1], 40000).into();
            let local: SocketAddr = ([127, 0, 0, 1], 80).into();
            let guest = Guest::new(Ends { client: peer.into(), local: Some(local.into()) }, None);
            let conn = ClientConn::of(crate::FrontId::HTTP, guest, rt::now(), Session::unlisted(peer.into()));
            let link = Link::new(Connection::server(Settings::default()), Client::new(worker, conn), rt::now(), None);

            // Exercise the `Request::of == None` rejection path in `Client::head` for 101 open streams.
            let mut client = Connection::client(Settings { max_concurrent_streams: 200, ..Settings::client() });
            for _ in 0..101 {
                client
                    .open(
                        &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")],
                        true,
                    )
                    .unwrap();
            }
            let wire = client.pending_output().to_vec();
            let mut bad = Fields::new();
            bad.push(b":method", b"GET");
            bad.push(b":path", b"/");
            bad.push(b":authority", b"bad host");
            let mut pos = 0;
            while pos < wire.len() && !link.conn.borrow().is_closed() {
                let Ok(n) = link.conn.borrow_mut().feed(&wire[pos..], 0) else { break };
                pos += n;
                let mut got = 0;
                loop {
                    let ev = link.conn.borrow_mut().poll_event();
                    let Some(ev) = ev else { break };
                    got += 1;
                    if let uniproxy_h2conn::Event::Request { stream, end_stream, .. } = ev {
                        Client::head(&link, stream, bad.clone(), end_stream);
                    }
                }
                let out_len = link.conn.borrow().pending_output().len();
                link.conn.borrow_mut().consume_output(out_len);
                if n == 0 && got == 0 {
                    break;
                }
            }
            assert!(link.glitches() >= 75, "expected glitches >= 75, got {}", link.glitches());
            assert!(
                link.conn.borrow().is_closed(),
                "expected connection to close with GOAWAY after repeated bad requests"
            );
        });
    }
}
