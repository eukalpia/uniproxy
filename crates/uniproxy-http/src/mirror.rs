//! `mirror`: the servers of another route get a copy of the requests of this one (`mirror` of nginx). What
//! becomes of a copy changes nothing but the counters: nobody waits for its answer, which is read and thrown
//! away.
//!
//! A copy goes when the request is whole: at once if it has no body or a small one, else when the last of the
//! body has gone to the server. Passed on piece by piece it would hold the client to the slower one of two
//! servers, or pile up here. So a copy is kept until then, it has a largest size, and of a larger request
//! there is none: a server that got a part of it would see another request.

use std::cell::{Cell, RefCell};
use std::io;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_core::announce::Client;
use uniproxy_core::greeting::Unfinished;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::Patience;
use uniproxy_core::sessions::Session;
use uniproxy_h1::{BodyKind, ChunkedDecoder, Limits, Response};
use uniproxy_route::{RouteId, Router};
use uniproxy_rt::{self as rt, AsyncStream, Leaving};

use crate::access_log;
use crate::decide::Plan;
use crate::exchange::{self, Body, Exchange, From, Gone, Head, Inlined, Intake, Outlet};
use crate::head::insert_header;
use crate::io::{BodyError, BodyLimits, last_chunk};
use crate::reply::head_len;
use crate::server_conn::ServerConn;
use crate::service::{HttpService, RouteRt, Worker};

/// The field that says that a request is a copy. What a client says there goes to no server of a route
/// with a mirror.
pub(crate) const MARK: &str = "x-mirrored";

/// The share that is every request.
const ALL: u32 = 1_000_000;

/// The `mirror` of a route.
pub(crate) struct Mirror {
    /// The route whose servers get the copies.
    to: usize,
    /// So many requests in a million.
    share: u32,
    body: bool,
    max_body: usize,
    timeout: Duration,
    max_copies: usize,
    /// The copies that are being made, or on their way.
    open: AtomicUsize,
    /// How they have ended, by [`End`].
    ended: [AtomicU64; 3],
}

/// What has become of a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// A server has answered it, whatever it said.
    Sent,
    /// There was no answer, or not in time.
    Failed,
    /// It has gone nowhere: too large, too many of them, or the request did not come to its end, or the handshake
    /// before it.
    Dropped,
}

/// Compiles the mirrors of the routes, which are called `names`, into `routes`.
pub(crate) fn compile(router: &Router, names: &[String], routes: &mut [RouteRt], errors: &mut Vec<String>) {
    let mirrors: Vec<_> = router.route_ids().map(|id| router.route_config(id).mirror.as_ref()).collect();
    for (index, mirror) in mirrors.iter().enumerate().filter_map(|(i, m)| Some((i, (*m)?))) {
        let mut wrong = |what: String| errors.push(format!("{}:{}:{}: mirror: {what}", mirror.route.file, mirror.route.line, mirror.route.col));
        let name = &mirror.route.text;
        let Some(to) = names.iter().position(|n| n == name) else {
            wrong(format!("нет маршрута с именем \"{name}\""));
            continue;
        };
        if !router.route_config(RouteId::from_index(to)).action.proxy().is_some_and(|p| !p.backends.is_empty() && p.fastcgi.is_none()) {
            wrong(format!("у маршрута \"{name}\" нет серверов HTTP, копии слать некому"));
            continue;
        }
        if to == index {
            wrong(format!("маршрут \"{name}\" шлёт копии сам себе"));
            continue;
        }
        if let RouteRt::Proxy(target) = &mut routes[to] {
            target.takes_copies = true;
        }
        if let RouteRt::Proxy(route) = &mut routes[index] {
            route.mirror = Some(Arc::new(Mirror {
                to,
                share: mirror.sample,
                body: mirror.body,
                max_body: usize::try_from(mirror.max_body.0).unwrap_or(usize::MAX),
                timeout: mirror.timeout,
                max_copies: mirror.max_copies as usize,
                open: AtomicUsize::new(0),
                ended: Default::default(),
            }));
        }
    }
}

impl HttpService {
    /// How the copies of each route with a `mirror` have ended: sent, failed, dropped.
    pub fn mirrors(&self) -> Vec<(String, [u64; 3])> {
        let of = |route: &RouteRt| route.proxy()?.mirror.as_ref().map(|m| m.ended.each_ref().map(|n| n.load(Relaxed)));
        self.routes.iter().zip(&self.route_names).filter_map(|(route, name)| Some((name.clone(), of(route)?))).collect()
    }
}

impl Mirror {
    /// Copies the request of `plan`, unless it is one of those that are left out. `sent`: its head as the
    /// server gets it, with what there is of its body, which is all of it if it is `whole` and is framed as `body` says.
    /// Returns a copy that waits for the rest.
    pub(crate) fn begin(self: &Arc<Self>, sent: &[u8], (body, whole): (BodyKind, bool), plan: &Plan, from: &From<'_>, w: &Rc<Worker>) -> Option<Box<Duplicate>> {
        if self.share < ALL && random(ALL) >= self.share {
            return None;
        }
        let place = Place::of(self)?;
        let (head, begun) = sent.split_at(head_len(sent));
        let framing = match body {
            BodyKind::None => Framing::None,
            _ if !self.body => Framing::Empty,
            BodyKind::Length(n) if n > self.max_body as u64 => return None,
            _ => Framing::Same,
        };
        let mut head = copied(head, framing);
        if let Some((tracer, traced)) = w.svc.tracing.as_ref().zip(plan.txn.as_deref().and_then(|t| t.trace.as_deref()))
            && let Some(fields) = traced.question(tracer)
        {
            fields.write(&mut head);
        }
        let mut copy = Box::new(Duplicate {
            w: w.clone(),
            place,
            head,
            body: Vec::new(),
            framing: (framing == Framing::Same && body == BodyKind::Chunked).then(|| Box::new(ChunkedDecoder::new(w.svc.limits))),
            kind: if framing == Framing::Same { body } else { BodyKind::None },
            facts: Facts { head: plan.server_head, idempotent: plan.idempotent, post: plan.post, safe: plan.safe, proves_connection: plan.proves_connection, early: plan.early.clone() },
            peer: from.peer,
            client: from.client.map(|c| (c.src, c.dst, c.alpn.map(<[u8]>::to_vec))),
        });
        if framing == Framing::Same && !copy.add(begun) {
            return None;
        }
        if !whole && framing == Framing::Same {
            return Some(copy);
        }
        copy.send();
        None
    }
}

/// What the head of a copy says of its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    /// That of the request.
    Same,
    /// There is none, though the request has one.
    Empty,
}

/// The head of a copy. (`head` is one of ours: a line for each field, with a colon and a space.)
fn copied(head: &[u8], framing: Framing) -> Vec<u8> {
    // The body is at hand: nobody has to ask for it.
    let is_out = |name: &[u8]| {
        name.eq_ignore_ascii_case(MARK.as_bytes())
            || name.eq_ignore_ascii_case(b"expect")
            || (framing == Framing::Empty && (name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"transfer-encoding")))
    };
    let mut out = Vec::with_capacity(head.len() + 32);
    for (i, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        let name = line.split(|&b| b == b':').next().unwrap_or_default();
        if i == 0 || !is_out(name) {
            out.extend_from_slice(line);
        }
    }
    insert_header(&mut out, MARK.as_bytes(), b"1");
    if framing == Framing::Empty {
        insert_header(&mut out, b"content-length", b"0");
    }
    out
}

/// A number below `most`, another one for each request.
fn random(most: u32) -> u32 {
    thread_local! {
        static STATE: Cell<u64> = Cell::new({
            let mut seed = [0; 8];
            // (Without it all threads leave out the same ones, which harms nobody.)
            let _ = getrandom::fill(&mut seed);
            u64::from_ne_bytes(seed) | 1
        });
    }
    // xorshift64 (Marsaglia): never zero.
    let mut x = STATE.get();
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    STATE.set(x);
    (((x >> 32) * u64::from(most)) >> 32) as u32
}

/// One of the copies that may be open at a time. When it is dropped, it counts as what it has ended as.
struct Place {
    mirror: Arc<Mirror>,
    end: Cell<End>,
}

impl Place {
    fn of(mirror: &Arc<Mirror>) -> Option<Place> {
        let before = mirror.open.fetch_add(1, Relaxed);
        let place = Place { mirror: mirror.clone(), end: Cell::new(End::Dropped) };
        (before < mirror.max_copies).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.mirror.open.fetch_sub(1, Relaxed);
        self.mirror.ended[self.end.get() as usize].fetch_add(1, Relaxed);
    }
}

/// What the plan for the request says of it.
struct Facts {
    head: bool,
    idempotent: bool,
    post: bool,
    safe: bool,
    proves_connection: bool,
    /// The handshake, if the request has come before its end.
    early: Option<Rc<dyn Unfinished>>,
}

/// A copy that is being made.
pub(crate) struct Duplicate {
    w: Rc<Worker>,
    place: Place,
    head: Vec<u8>,
    /// As it goes to the server: a chunked one with its chunks.
    body: Vec<u8>,
    /// Reads the chunks of the request: what comes behind the last one is not copied. (A server of HTTP/1.1 may take
    /// trailers for fields of the head.)
    framing: Option<Box<ChunkedDecoder>>,
    kind: BodyKind,
    facts: Facts,
    peer: Addr,
    /// For a server that wants the PROXY header: the addresses of the client connection, and its protocol.
    client: Option<(Addr, Addr, Option<Vec<u8>>)>,
}

impl Duplicate {
    /// Adds what has come of the body. `false`: that is too much.
    fn add(&mut self, mut bytes: &[u8]) -> bool {
        let most = self.place.mirror.max_body;
        let Some(framing) = &mut self.framing else {
            let fits = self.body.len() + bytes.len() <= most;
            if fits {
                self.body.extend_from_slice(bytes);
            }
            return fits;
        };
        while !bytes.is_empty() {
            // (It is our own framing, and good.)
            let Ok(piece) = framing.decode(bytes) else { return false };
            if let Some(data) = piece.data.filter(|data| !data.is_empty()) {
                if self.body.len() + data.len() > most {
                    return false;
                }
                self.body.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                self.body.extend_from_slice(&bytes[data]);
                self.body.extend_from_slice(b"\r\n");
            }
            if piece.done {
                last_chunk(std::iter::empty(), &mut self.body);
                return true;
            }
            if piece.consumed == 0 {
                return false;
            }
            bytes = &bytes[piece.consumed..];
        }
        true
    }

    /// The request is whole. The copy goes in a task of its own: a client that leaves does not take it along.
    pub(crate) fn send(self: Box<Self>) {
        rt::spawn(async move {
            let Duplicate { w, place, head, body, kind, facts, peer, client, .. } = *self;
            let mirror = &place.mirror;
            // Its server hears nothing of early data: a copy has time, and goes when the client is known to be there.
            // One whose handshake does not come to its end leaves no copy.
            if let Some(early) = facts.early.filter(|early| early.is_pending())
                && !early.passes().await
            {
                return;
            }
            place.end.set(End::Failed);
            let mut ex = Exchange::new(head.len());
            let Some(plan) = Plan::of_question(&w.svc, mirror.to, head, facts.proves_connection) else { return };
            let plan = Plan { body: kind, server_head: facts.head, idempotent: facts.idempotent, post: facts.post, safe: facts.safe, ..plan };
            // Not the session of the client: a server that signs a connection in must not bind the client's.
            let session = Session::unlisted(peer);
            let client = client.as_ref().map(|(src, dst, alpn)| Client { src: *src, dst: *dst, alpn: alpn.as_deref() });
            let from = From { peer, client, session: &session, via: false, first: false, last_server: None };
            let (began, mut nobody, mut never) = (rt::now(), Nobody::default(), Leaving::NEVER);
            let ran = rt::timeout(mirror.timeout, pin!(exchange::run(&mut Whole(Rc::new(body)), &mut nobody, plan, from, &mut never, &w, &mut ex))).await;
            if ran.is_err() {
                (ex.status, ex.term) = (504, "sH");
            } else if nobody.whole && !nobody.failed {
                place.end.set(End::Sent);
            }
            access_log::count_question(&w, mirror.to, &ex, rt::now() - began);
        });
    }
}

/// The way of a body to a server, past a copy of it.
pub(crate) struct Copying<'a, T> {
    pub to: &'a T,
    pub copy: &'a RefCell<Option<Box<Duplicate>>>,
}

impl<T: AsyncStream> AsyncStream for Copying<'_, T> {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        let too_much = self.copy.borrow_mut().as_mut().is_some_and(|copy| !copy.add(buf.as_slice()));
        if too_much {
            self.copy.take();
        }
        self.to.send_all(buf).await
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        self.to.shutdown_write().await
    }
}

/// The body of a copy. All attempts to send it have the same one.
struct Whole(Rc<Vec<u8>>);

impl Intake for Whole {
    fn check(&self, _: &Plan, _: &Limits) -> Result<(), u16> {
        Ok(())
    }

    fn inline_body(&mut self, _: BodyKind, most: usize, head: &mut Vec<u8>) -> Inlined {
        if self.0.len() <= most {
            head.extend_from_slice(&std::mem::take(&mut self.0));
        }
        Inlined { sent: 0, whole: true }
    }

    fn rest(&mut self) -> Option<Rc<Vec<u8>>> {
        (!self.0.is_empty()).then(|| self.0.clone())
    }

    async fn send_body<T: AsyncStream>(&mut self, _: &T, _: BodyKind, _: u64, _: &BodyLimits<'_>, _: &Cell<u64>) -> Result<(), BodyError> {
        Ok(())
    }
}

/// Reads the answer to a copy.
#[derive(Default)]
struct Nobody {
    /// It came to its end.
    whole: bool,
    /// There was none, and this is our own page about it.
    failed: bool,
}

impl Outlet for Nobody {
    async fn interim(&mut self, _: &Response<'_, '_>) -> Result<(), Gone> {
        Ok(())
    }

    fn start(&mut self, _: &Head<'_>) -> Result<(), ()> {
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        let Body { source, buf, kind, limits, idle, .. } = body;
        exchange::read_body(source, buf, kind, limits, idle, &mut async |_: &[u8]| Ok(())).await?;
        self.whole = true;
        Ok(())
    }

    async fn tunnel(&mut self, _: &ServerConn, _: &[u8], _: Patience, _: &Pace, _: &dyn Fn(Way, u64)) {}

    async fn answer(&mut self, _: Vec<u8>, _: bool, _: &Pace) -> Result<(), Gone> {
        self.failed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_head_of_a_copy_says_that_it_is_one() {
        let head = b"POST /x-mirrored:1 HTTP/1.1\r\nhost: a\r\nX-Mirrored: 0\r\nExpect: 100-continue\r\ncontent-length: 5\r\nx: y\r\n\r\n";
        let text = |framing| String::from_utf8(copied(head, framing)).unwrap();
        assert_eq!(text(Framing::Same), "POST /x-mirrored:1 HTTP/1.1\r\nhost: a\r\ncontent-length: 5\r\nx: y\r\nx-mirrored: 1\r\n\r\n");
        assert_eq!(text(Framing::Empty), "POST /x-mirrored:1 HTTP/1.1\r\nhost: a\r\nx: y\r\nx-mirrored: 1\r\ncontent-length: 0\r\n\r\n");
    }

    /// Each attempt writes the head anew. A body of many megabytes is not copied for that.
    #[test]
    fn a_large_body_stays_where_it_is() {
        let (small, large) = (vec![b'a'; 100], vec![b'b'; 100_000]);
        let mut head = b"head".to_vec();
        let mut whole = Whole(Rc::new(small.clone()));
        assert!(whole.inline_body(BodyKind::Length(100), 16 * 1024, &mut head).whole);
        assert_eq!((head.len(), whole.rest()), (104, None));
        let body = Rc::new(large);
        let mut whole = Whole(body.clone());
        assert!(whole.inline_body(BodyKind::Length(100_000), 16 * 1024, &mut head).whole);
        assert_eq!(head.len(), 104);
        assert!(whole.rest().is_some_and(|rest| Rc::ptr_eq(&rest, &body)));
    }

    #[test]
    fn a_share_is_as_large_as_it_says() {
        for share in [1_000, 100_000, 500_000] {
            let taken = (0..1_000_000).filter(|_| random(ALL) < share).count() as f64;
            let expected = f64::from(share);
            assert!((taken - expected).abs() < 6.0 * expected.sqrt(), "{taken} of {expected}");
        }
    }
}
