//! One request: its fields as the request the rest of the proxy works with, the decision about
//! it, and its exchange.

use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_h1::{BodyKind, Header, Request as Http1, Version, check_host, check_request_line, expects_continue};
use uniproxy_h2conn::Fields;
use uniproxy_rt::{self as rt, Leaving};

use super::extended::Extended;
use super::intake::MuxIn;
use super::outlet::MuxOut;
use super::{Client, Inbox, Stream};
use crate::access_log::{self, LogLine, Reached};
use crate::client_conn::ClientConn;
use crate::decide::{self, Broken, Memo, Plan, Waiting};
use crate::exchange::{self, Exchange};
use crate::fields::Room;
use crate::head::method_from;
use crate::reply::{Halt, Over, OwnReply};
use crate::service::Worker;
use crate::timeline::Arrival;
use crate::txn::Txn;

/// The head of a request, in HTTP/1 terms.
struct Asks {
    /// First the method with the target. Then `host` (from `:authority`) and the others, the cookies
    /// joined (RFC 9113 8.2.3, RFC 9114 4.2.1).
    fields: Fields,
    /// The stream is asked for another protocol.
    extended: Option<Extended>,
}

impl Asks {
    /// `None` for one that could not come over HTTP/1.1, where it goes from here: the same request
    /// must not mean one thing to us and another to a server. (The connection has validated the
    /// names and the values already.)
    fn of(came: &Fields) -> Option<Asks> {
        let extended = came.get(b":protocol").map(|protocol| Extended::new(protocol.to_vec()));
        let method = if extended.is_some() { b"GET" } else { came.get(b":method")? };
        let host = came.get(b":authority").or_else(|| came.get(b"host"));
        let target = came.get(b":path").or(host)?; // CONNECT has no path
        check_request_line(method, target).ok()?;
        let mut fields = Fields::with_capacity(came.len() + 4, came.size() + 128);
        fields.push(method, target);
        if let Some(host) = host {
            check_host(host).ok()?;
            fields.push(b"host", host);
        }
        let cookies: Vec<&[u8]> = came.iter().filter(|(n, _)| *n == b"cookie").map(|(_, v)| v).collect();
        let said_here = |n: &[u8]| n.starts_with(b":") || n == b"host" || n == b"cookie" || extended.as_ref().is_some_and(|e| e.replaces(n));
        came.iter().filter(|(n, _)| !said_here(n)).for_each(|(n, v)| fields.push(n, v));
        match cookies[..] {
            [] => {}
            [one] => fields.push(b"cookie", one),
            _ => fields.push(b"cookie", &cookies.join(&b"; "[..])),
        }
        if let Some(e) = &extended {
            e.ask(&mut fields);
        }
        Some(Asks { fields, extended })
    }

    /// The size of the head as HTTP/1.1 writes it: the request line and each field, with their
    /// CRLFs and the blank line that ends them. A limit on heads means the same to every version.
    fn size_as_http1(&self) -> usize {
        // The first of the fields is the method and the target.
        let around = b"  HTTP/1.1\r\n\r\n".len() + b": \r\n".len() * self.fields.len().saturating_sub(1);
        self.fields.size() + around
    }

    /// Whether the client may wait for a `100 Continue` before it sends the body.
    fn expects_continue(&self) -> bool {
        self.fields.iter().skip(1).any(|(name, value)| name == b"expect" && expects_continue(&[Header { name, value }]))
    }

    /// The method and the target.
    fn line(&self) -> (&[u8], &[u8]) {
        self.fields.iter().next().unwrap_or_default()
    }

    fn decide(&self, w: &Worker, conn: &Rc<ClientConn>, ended: bool, memo: &mut Memo) -> Result<Plan, Halt> {
        let mut room = Room::new();
        let headers = room.hold(self.fields.iter().skip(1).map(|(name, value)| Header { name, value }));
        let (method, target) = self.line();
        let req = Http1 { method: method_from(method), target, version: Version::Http11, headers };
        // The connection checks the DATA frames against `content-length`.
        let length = headers
            .iter()
            .find(|h| h.name == b"content-length")
            .and_then(|h| std::str::from_utf8(h.value).ok()?.parse::<u64>().ok());
        // What follows a request for another protocol is no body.
        let body = match (ended || self.extended.is_some(), length) {
            (true, _) => BodyKind::None,
            (false, Some(n)) => BodyKind::Length(n),
            (false, None) => BodyKind::Chunked,
        };
        decide::decide(w, conn, &req, body, memo)
    }

    /// The length of the same head in HTTP/1, which tells more than the compressed one.
    fn size(&self) -> usize {
        self.fields.size() + b"  HTTP/1.1\r\n\r\n".len() + (self.fields.len() - 1) * b": \r\n".len()
    }

    fn log_line(&self, conn: &ClientConn) -> LogLine {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let (method, target) = self.line();
        LogLine { method: text(method), target: text(target), version: format!("HTTP/{}.0", conn.speaks.major()) }
    }
}

const _: () = assert!(uniproxy_rules::MOST_BODY <= 65_536 / 2 && decide::BODY_SEEN <= uniproxy_rules::MOST_BODY);

/// A request that is being decided.
struct Asked<'a, S> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    head: &'a Asks,
    ended: bool,
    stream: S,
    sent_continue: bool,
}

impl<S: Stream> Waiting for Asked<'_, S> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        memo.sent_continue |= self.sent_continue;
        self.head.decide(self.w, self.conn, self.ended, memo)
    }

    /// (A reset of the stream ends the whole task, and the wait with it.)
    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        rt::sleep(time).await;
        Ok(())
    }

    /// `enough` is at most half of what a stream takes: a client can always send as much, also
    /// one that pads its frames (what padding took comes back when it is half of the window).
    async fn body(&mut self, enough: usize, most: Option<u64>, time: Duration) -> Result<Vec<u8>, Broken> {
        let inbox = self.stream.inbox();
        // A client that waits for a 100 would wait for us, and we for it.
        if !self.sent_continue && !inbox.has_ended() && inbox.waiting() == 0 && self.head.expects_continue() {
            self.stream.send_fields(&[(b":status", b"100")], false).map_err(|()| Broken::Gone)?;
            self.sent_continue = true;
        }
        wait_body(inbox, enough, most, time).await
    }
}

async fn wait_body(inbox: &Inbox, enough: usize, max_body: Option<u64>, time: Duration) -> Result<Vec<u8>, Broken> {
    let over = || max_body.is_some_and(|m| inbox.waiting() as u64 > m);
    let arrived = async {
        while !inbox.has_ended() && inbox.waiting() < enough {
            if over() {
                return Err(Broken::Refused(413));
            }
            inbox.arrived.wait().await;
        }
        if over() {
            return Err(Broken::Refused(413));
        }
        Ok(())
    };
    rt::timeout(time, pin!(arrived)).await.map_err(|_| Broken::Refused(408))??;
    Ok(inbox.peek())
}

/// A request that has come on a stream.
pub(crate) struct Request {
    head: Asks,
    came: Arrival,
    /// It has no body.
    ended: bool,
}

impl Request {
    /// The request on the stream `id` with these fields. `None` without a method.
    pub fn of(client: &Client, id: u64, fields: &Fields, ended: bool) -> Option<Request> {
        let head = Asks::of(fields)?;
        // The head comes at once: how long it took is not known.
        let now = rt::now();
        let came = Arrival::new(&client.w, &client.conn, id, client.last_request.replace(Some(now)), now, Some(now));
        Some(Request { head, came, ended })
    }

    /// Logs and counts a stream head that [`Request::of`] refused before it could be served. `told`:
    /// the log wants to hear of it. (The connection has not had a request by that.)
    pub fn rejected(client: &Client, id: u64, fields: &Fields, told: bool) {
        let now = rt::now();
        let came = Arrival::new(&client.w, &client.conn, id, client.last_request.get(), now, Some(now));
        client.conn.session.count_request();
        Request::bad(client, &came, fields.size(), told);
    }

    /// Logs what has ended a connection: bytes that are no protocol, or too much against it.
    pub fn unread(client: &Client) {
        let now = rt::now();
        let came = Arrival::new(&client.w, &client.conn, 0, client.last_request.get(), now, None);
        Request::bad(client, &came, 0, true);
    }

    fn bad(client: &Client, came: &Arrival, size: usize, told: bool) {
        let line = client.w.log.as_ref().filter(|_| told).map(|_| LogLine::unread());
        let mut ex = Exchange::new(size);
        ex.status = 400;
        ex.term = "PR";
        access_log::finished(&client.w, &client.conn, Reached { site: None, route: None }, line.as_ref(), &mut ex, None, came);
    }

    /// Serves it to the end. A client that leaves, or resets the stream, ends the whole task.
    pub async fn serve(self, client: &Client, stream: impl Stream) {
        let Request { head, came, ended } = self;
        let Client { w, conn, last_server, .. } = client;
        let extended = head.extended.as_ref();
        conn.session.count_request();
        let mut memo = Memo::new(came);
        let mut asked = Asked { w, conn, head: &head, ended, stream, sent_continue: false };
        let decided = if head.size_as_http1() >= w.svc.opts.max_head {
            // Too large for an HTTP/1.1 head: it is refused on its stream, and no server sees it.
            Err(Over::Reply(OwnReply::of(w.svc.errors.generated(None, 431, &[], false), false)))
        } else {
            match asked.decide(&mut memo) {
                Ok(plan) => Ok(plan),
                // Boxed: few requests wait, and every connection would carry the state of it.
                Err(halt) => match Box::pin(decide::settle(&mut asked, halt, &mut memo, w)).await {
                    Some(decided) => decided,
                    None => return,
                },
            }
        };
        let who = memo.client(conn);
        let mut done = Finished {
            w,
            who,
            reached: Reached { site: memo.site, route: decided.as_ref().ok().map(|p| p.route) },
            line: w.log.as_ref().map(|_| head.log_line(conn)),
            ex: Exchange::new(head.size()),
            txn: memo.txn(),
            came,
            inbox: stream.inbox(),
            reset: true,
        };
        let mut out = MuxOut::new(stream, extended, w.svc.opts.write_timeout);
        match decided {
            Ok(plan) => {
                let from = exchange::From {
                    peer: who.peer,
                    client: who.as_client(),
                    session: &conn.session,
                    via: who.via.is_some(),
                    first: came.first,
                    last_server: last_server.get(),
                };
                let (inn, mut never) = (&mut MuxIn { stream, extended: extended.is_some() }, Leaving::NEVER);
                pin!(exchange::run(inn, &mut out, plan, from, &mut never, w, &mut done.ex)).await;
                last_server.set(done.ex.served_by.or(last_server.get()));
            }
            // This ends its other requests too.
            Err(Over::Part(how)) => {
                conn.session.part(how);
                done.ex.parted();
            }
            Err(Over::File(_)) => unreachable!("a stream asks for no quick file"),
            Err(Over::Reply(OwnReply { bytes, shared, denied, delay, cached, pace, .. })) => {
                if let Some(d) = delay {
                    rt::sleep(d).await;
                }
                let head_only = head.line().0 == b"HEAD";
                done.ex.answered(&bytes);
                if delay.is_some() {
                    done.ex.term = "PT";
                }
                if let Some(b) = &shared
                    && !head_only
                {
                    done.ex.bytes_out.set(done.ex.bytes_out.get() + b.len() as u64);
                }
                (done.ex.cached, done.ex.cache, done.ex.denied) = (cached, cached.then_some(uniproxy_cache::Status::Hit), denied);
                let _ = out.answer_shared(bytes, shared, head_only, &pace).await;
            }
        }
        out.close();
        done.reset = false;
    }
}

/// Logs and counts a request when it is over, also when the client resets its stream: that
/// drops the task wherever it waits.
struct Finished<'a> {
    w: &'a Worker,
    who: &'a ClientConn,
    reached: Reached,
    line: Option<LogLine>,
    ex: Exchange,
    txn: Option<&'a Txn>,
    came: Arrival,
    inbox: &'a Inbox,
    /// The task did not get to its end.
    reset: bool,
}

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        if self.reset {
            self.ex.term = self.ex.abandoned();
        }
        self.ex.resets.client = self.inbox.reset_code();
        access_log::finished(self.w, self.who, self.reached, self.line.as_ref(), &mut self.ex, self.txn, &self.came);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_body_rejects_oversized_body_with_413() {
        rt::block_on(async {
            // Unended body exceeding max_body must fail with 413 immediately, not 408 timeout.
            let inbox = Inbox::default();
            inbox.push(vec![b'a'; 200], false);
            let res = wait_body(&inbox, 4096, Some(100), Duration::from_millis(50)).await;
            assert!(matches!(res, Err(Broken::Refused(413))), "unended oversized body must return 413");

            // Ended body exceeding max_body must also fail with 413.
            let inbox = Inbox::default();
            inbox.push(vec![b'a'; 200], true);
            let res = wait_body(&inbox, 4096, Some(100), Duration::from_millis(50)).await;
            assert!(matches!(res, Err(Broken::Refused(413))), "ended oversized body must return 413");

            // Ended body within max_body succeeds.
            let inbox = Inbox::default();
            inbox.push(vec![b'a'; 100], true);
            let res = wait_body(&inbox, 4096, Some(100), Duration::from_millis(50)).await;
            assert!(matches!(res, Ok(b) if b.len() == 100));
        });
    }
}
