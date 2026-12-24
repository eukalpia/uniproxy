//! One request: its fields as the request the rest of the proxy works with, the decision about
//! it, and its exchange.

use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_h1::{BodyKind, Header, Request as Http1, Version};
use uniproxy_rt::{self as rt, Leaving};

use super::extended::Extended;
use super::intake::MuxIn;
use super::outlet::MuxOut;
use super::{Client, Inbox, Stream};
use crate::access_log::{self, LogLine, Reached};
use crate::client_conn::ClientConn;
use crate::decide::{self, Broken, Memo, Plan, Waiting};
use crate::exchange::{self, Exchange};
use crate::head::method_from;
use crate::reply::{Halt, Over, OwnReply};
use crate::service::Worker;
use crate::timeline::Arrival;
use crate::txn::Txn;

/// The fields of a request, in HTTP/1 terms.
struct Fields {
    method: Vec<u8>,
    target: Vec<u8>,
    /// `host` first (from `:authority`), cookies joined (RFC 9113 8.2.3, RFC 9114 4.2.1).
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The stream is asked for another protocol.
    extended: Option<Extended>,
}

impl Fields {
    /// `None` without a method. (The connection has validated the fields already.)
    fn of(headers: Vec<(Vec<u8>, Vec<u8>)>) -> Option<Fields> {
        let (mut method, mut path, mut authority, mut extended) = (None, None, None, None);
        let mut fields = Vec::with_capacity(headers.len() + 1);
        let mut cookies: Vec<Vec<u8>> = Vec::new();
        for (n, v) in headers {
            match n.as_slice() {
                b":method" => method = Some(v),
                b":path" => path = Some(v),
                b":authority" => authority = Some(v),
                b":scheme" => {}
                b":protocol" => extended = Some(Extended::new(v)),
                b"cookie" => cookies.push(v),
                b"host" => {
                    authority.get_or_insert(v);
                }
                _ => fields.push((n, v)),
            }
        }
        if let Some(a) = authority {
            fields.insert(0, (b"host".to_vec(), a));
        }
        if !cookies.is_empty() {
            fields.push((b"cookie".to_vec(), cookies.join(&b"; "[..])));
        }
        if let Some(e) = &extended {
            method = Some(b"GET".to_vec());
            e.ask(&mut fields);
        }
        Some(Fields { method: method?, target: path.unwrap_or_else(|| b"*".to_vec()), headers: fields, extended })
    }

    fn decide(&self, w: &Worker, conn: &Rc<ClientConn>, ended: bool, memo: &mut Memo) -> Result<Plan, Halt> {
        let headers: Vec<Header<'_>> = self.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
        let req = Http1 { method: method_from(&self.method), target: &self.target, version: Version::Http11, headers: &headers };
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
        let line = self.method.len() + self.target.len() + b"  HTTP/1.1\r\n\r\n".len();
        line + self.headers.iter().map(|(n, v)| n.len() + v.len() + b": \r\n".len()).sum::<usize>()
    }

    fn log_line(&self, conn: &ClientConn) -> LogLine {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        LogLine { method: text(&self.method), target: text(&self.target), version: format!("HTTP/{}.0", conn.speaks.major()) }
    }
}

const _: () = assert!(uniproxy_rules::MOST_BODY <= 65_536 / 2 && decide::BODY_SEEN <= uniproxy_rules::MOST_BODY);

/// A request that is being decided.
struct Asked<'a> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    fields: &'a Fields,
    ended: bool,
    inbox: &'a Inbox,
}

impl Waiting for Asked<'_> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        self.fields.decide(self.w, self.conn, self.ended, memo)
    }

    /// (A reset of the stream ends the whole task, and the wait with it.)
    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        rt::sleep(time).await;
        Ok(())
    }

    /// `enough` is at most half of what a stream takes: a client can always send as much, also
    /// one that pads its frames (what padding took comes back when it is half of the window).
    async fn body(&mut self, enough: usize, time: Duration) -> Result<Vec<u8>, Broken> {
        let arrived = async {
            while !self.inbox.has_ended() && self.inbox.waiting() < enough {
                self.inbox.arrived.wait().await;
            }
        };
        rt::timeout(time, pin!(arrived)).await.map_err(|_| Broken::Refused(408))?;
        Ok(self.inbox.peek())
    }
}

/// A request that has come on a stream.
pub(crate) struct Request {
    fields: Fields,
    came: Arrival,
    /// It has no body.
    ended: bool,
}

impl Request {
    /// The request on the stream `id` with these fields. `None` without a method.
    pub fn of(client: &Client, id: u64, headers: Vec<(Vec<u8>, Vec<u8>)>, ended: bool) -> Option<Request> {
        let fields = Fields::of(headers)?;
        // The head comes at once: how long it took is not known.
        let now = rt::now();
        let came = Arrival::new(&client.w, &client.conn, id, client.last_request.replace(Some(now)), now, Some(now));
        Some(Request { fields, came, ended })
    }

    /// Serves it to the end. A client that leaves, or resets the stream, ends the whole task.
    pub async fn serve(self, client: &Client, stream: impl Stream) {
        let Request { fields, came, ended } = self;
        let Client { w, conn, last_server, .. } = client;
        let extended = fields.extended.as_ref();
        conn.session.count_request();
        let mut memo = Memo::new(came);
        let mut asked = Asked { w, conn, fields: &fields, ended, inbox: stream.inbox() };
        let decided = match asked.decide(&mut memo) {
            Ok(plan) => Ok(plan),
            // Boxed: few requests wait, and every connection would carry the state of it.
            Err(halt) => match Box::pin(decide::settle(&mut asked, halt, &mut memo, w)).await {
                Some(decided) => decided,
                None => return,
            },
        };
        let who = memo.client(conn);
        let mut done = Finished {
            w,
            who,
            reached: Reached { site: memo.site, route: decided.as_ref().ok().map(|p| p.route) },
            line: w.log.as_ref().map(|_| fields.log_line(conn)),
            ex: Exchange::new(fields.size()),
            txn: memo.txn(),
            came,
            reset: true,
        };
        let mut out = MuxOut::new(stream, extended, w.svc.opts.write_timeout);
        match decided {
            Ok(plan) => {
                let from = exchange::From {
                    peer: who.peer,
                    client: who.as_client(),
                    session: &conn.session,
                    first: came.first,
                    last_server: last_server.get(),
                };
                let (inn, mut never) = (&mut MuxIn { stream, extended: extended.is_some() }, Leaving::NEVER);
                exchange::run(inn, &mut out, plan, from, &mut never, w, &mut done.ex).await;
                last_server.set(done.ex.served_by.or(last_server.get()));
            }
            // This ends its other requests too.
            Err(Over::Part(how)) => {
                conn.session.part(how);
                done.ex.parted();
            }
            Err(Over::Reply(OwnReply { bytes, denied, delay, cached, pace, .. })) => {
                if let Some(d) = delay {
                    rt::sleep(d).await;
                }
                done.ex.answered(&bytes);
                (done.ex.cached, done.ex.denied) = (cached, denied);
                let _ = exchange::Outlet::answer(&mut out, bytes, fields.method == b"HEAD", &pace).await;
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
    /// The task did not get to its end.
    reset: bool,
}

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        if self.reset {
            self.ex.term = self.ex.abandoned();
        }
        access_log::finished(self.w, self.who, self.reached, self.line.as_ref(), &mut self.ex, self.txn, &self.came);
    }
}
