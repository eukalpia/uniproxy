//! An answer that the cache may keep, fetched for all who want it.
//!
//! The server is asked by a task of its own, so that the answer comes at the pace of the server and of the disk, and not
//! at that of the client who was the first to ask; and so that it comes also if that client leaves. The head of the
//! answer goes back to the client's own task: an answer that is not for others takes the usual way from there on. One that
//! may be stored is read by a second task (`keep`), and all clients read what has come of it, the first one like the
//! others.
//!
//! Everything here has an end: a wait for others by `coalesce.wait`, a wait for the server when there is an old answer by
//! `stale.after`, the fetch itself by the timeouts of the route, and one that nobody waits for any more by [`ALONE`].

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_cache::{Alone, Coming, Follows, Heard, Lead, ResponseView, Seat, Status, StoreTicket, Unfit, Use, Watch as Seats};
use uniproxy_core::announce::Client;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::Patience;
use uniproxy_core::sessions::Session;
use uniproxy_h1::{BodyKind, Response};
use uniproxy_rt::{self as rt, AsyncStream as _, Leaving};
use uniproxy_rules::Packets;

use super::acquire::Acquired;
use super::attempt::{self, GotHead, LEFT};
use super::flow::Flow;
use super::opened::{Opened, Raw};
use super::respond::{Answered, Asked, Kept, Storing, respond};
use super::stored::{Bytes, Ready, send, tell};
use super::watch::{Caller, Watch};
use super::whose::may_be_for_all;
use super::{Body, CompressReq, Exchange, Fail, From, Gone, Head, Outlet, Request, Source, read_body};
use crate::access_log;
use crate::decide::{Persistence, Plan, Times, unix_now};
use crate::head::insert_header;
use crate::io::BodyError;
use crate::reply::{Pages, ReqSnapshot, status_of};
use crate::server_conn::ServerConn;
use crate::service::{ProxyRoute, RouteRt, SiteCaches, Worker};

/// So long a fetch goes on when nobody waits for it any more: enough for a picture, and not for a film.
const ALONE: Duration = Duration::from_secs(10);
/// So long it waits for a client that reads too slowly an answer which cannot be stored.
const PATIENCE: Duration = Duration::from_secs(10);
/// So long it waits for a disk that is slower than the server, once. After that the disk keeps up, or the answer is not
/// stored.
const DISK: Duration = Duration::from_millis(300);
/// So often a request that has waited in vain begins again.
const ROUNDS: u32 = 4;

/// What the client gets, or that it has to ask the server by itself.
pub(super) enum Served {
    Done(Result<bool, Fail>),
    /// The answer to the request may be stored with this ticket.
    Alone(Box<StoreTicket>),
}

/// The client of a fetch, with what it takes to answer it.
pub(super) struct Asker<'a, 'c, O> {
    pub to: &'a mut Caller<'c, O>,
    pub plan: &'a mut Plan,
    pub from: From<'a>,
    pub pages: Pages<'a>,
    pub w: &'a Rc<Worker>,
    pub caches: &'a SiteCaches,
    pub ex: &'a mut Exchange,
    /// How long the client may be silent, if the rules on the answer have changed it.
    pub silence: Option<Duration>,
    pub began: Instant,
}

/// How a request gets an answer that is not in the cache.
pub(super) enum How {
    Alone,
    /// Together with all who want the same.
    Shared,
    /// From the piece with this number on.
    InPieces(u64),
}

pub(super) fn how(ticket: Box<StoreTicket>, plan: &Plan, route: &ProxyRoute) -> (Box<StoreTicket>, How) {
    if !may_be_for_all(plan, route) {
        return (ticket, How::Alone);
    }
    let (now, p) = (unix_now(), &plan.persistence);
    // With an old answer it does not matter who is asked: the question is only whether that is still good.
    let is_bound = !ticket.has_old() && (plan.sticking.is_some() || p.server.is_some() || p.cookie.is_some());
    // (Nothing can be replaced in a part of a body, nor can that be opened.)
    let can_be_cut = !is_bound && route.replace.is_none() && route.openings.is_none();
    let how = match ticket.first_piece(now).filter(|_| can_be_cut) {
        Some(first) => How::InPieces(first),
        None if can_be_cut && ticket.begins_in_pieces(now) => How::InPieces(0),
        None if !is_bound && ticket.may_share(now) && (ticket.has_old() || !ticket.wants_part()) => How::Shared,
        None => How::Alone,
    };
    (ticket, how)
}

/// What has come of a request for an answer.
pub(super) enum Obtained {
    /// The old answer in the ticket is to be given, for this reason.
    Old(Box<StoreTicket>, Status),
    Comes { ticket: Box<StoreTicket>, coming: Arc<Coming>, seat: Seat, follows: Follows, status: Status },
    /// The client has its answer, or there is none for it.
    Done(Result<bool, Fail>),
    Alone(Box<StoreTicket>),
}

/// Answers the request with what is in the cache, or what comes there.
pub(super) async fn serve<O: Outlet>(to: &mut Caller<'_, O>, ticket: Box<StoreTicket>, plan: &mut Plan, from: From<'_>, w: &Rc<Worker>, pages: Pages<'_>, ex: &mut Exchange) -> Served {
    let Some(caches) = w.svc.site_caches[plan.site].as_ref() else { return Served::Alone(ticket) };
    Asker { to, plan, from, pages, w, caches, ex, silence: None, began: rt::now() }.serve(ticket).await
}

impl<O: Outlet> Asker<'_, '_, O> {
    async fn serve(mut self, ticket: Box<StoreTicket>) -> Served {
        match self.obtain(ticket).await {
            Obtained::Old(ticket, status) => self.old(&ticket, status).await,
            Obtained::Comes { ticket, coming, seat, follows, status } => self.follow(ticket, coming, seat, follows, status).await,
            Obtained::Done(done) => Served::Done(done),
            Obtained::Alone(ticket) => Served::Alone(ticket),
        }
    }

    pub async fn obtain(&mut self, mut ticket: Box<StoreTicket>) -> Obtained {
        let now = unix_now();
        if ticket.old_is_good(Use::Updating, now) {
            self.renew_behind(&ticket);
            return Obtained::Old(ticket, Status::Updating);
        }
        let has_spare = |ticket: &StoreTicket| ticket.old_is_good(Use::Error, unix_now());
        if ticket.has_just_failed(now) && has_spare(&ticket) {
            return Obtained::Old(ticket, Status::Stale);
        }
        if !self.is_known().await {
            return Obtained::Done(Err(LEFT));
        }
        let limit = if has_spare(&ticket) { self.caches.after } else { self.caches.wait };
        let end = rt::now() + limit;
        let mut after = None;
        for _ in 0..ROUNDS {
            let Some((lead, seat)) = ticket.join(after.as_ref()) else { break };
            let is_mine = lead.is_some();
            let mut handed = None;
            if let Some(lead) = lead {
                self.mirror();
                let (give, take) = hand_over();
                // (The answer to a HEAD is not for the others: a GET is sent, and nothing of it is for this client alone.)
                let give = (!ticket.is_for_head()).then_some(give);
                handed = give.is_some().then_some(take);
                self.template().order(&ticket, lead, None).go(give);
            }
            if let Some(take) = handed {
                match self.first(&mut ticket, take, end).await {
                    First::Hears => {}
                    First::Asks => break,
                    First::Old(status) => return Obtained::Old(ticket, status),
                    First::Done(done) => return Obtained::Done(done),
                }
            }
            // (The first one waits as long as the server may take, unless there is something else to give.)
            let left = end.saturating_duration_since(rt::now());
            let left = if is_mine && !has_spare(&ticket) { None } else { Some(left) };
            let heard = {
                let wait = pin!(until(left, poll_fn(|cx| seat.poll_head(cx.waker()))));
                self.to.watch.during(wait).await
            };
            let heard = match heard {
                None => return Obtained::Done(Err(LEFT)),
                Some(None) if has_spare(&ticket) => return Obtained::Old(ticket, Status::Stale),
                Some(None) => break,
                Some(Some(heard)) => heard,
            };
            match heard {
                Heard::Comes(coming) => match ticket.follow(&coming, &seat, unix_now()) {
                    Ok(follows) => {
                        let status = if is_mine { ticket.status() } else { Status::Hit };
                        return Obtained::Comes { ticket, coming, seat, follows, status };
                    }
                    Err(Unfit::OtherVariant) => after = Some(Heard::Comes(coming)),
                    Err(Unfit::Far) => break,
                },
                Heard::Renewed(news) if ticket.renew_as(&news) => {
                    return Obtained::Old(ticket, if is_mine { Status::Revalidated } else { Status::Hit });
                }
                Heard::Failed(_) if has_spare(&ticket) => return Obtained::Old(ticket, Status::Stale),
                Heard::Failed(status) => {
                    tell(self.ex, self.plan, self.pages, ticket.status());
                    // (Of those who have only waited nobody has seen the server.)
                    let term = if self.ex.tried.is_some() { self.ex.term } else { "SC" };
                    return Obtained::Done(Err(Fail::Answer(status, term)));
                }
                Heard::Unshared => break,
                Heard::Renewed(_) | Heard::Gone => {}
            }
        }
        Obtained::Alone(ticket)
    }

    /// What is fetched for all is asked for by a client that is there itself. One that has sent its request as early data
    /// is waited for: the server may not want what may be a repetition, and the others would wait for this
    /// client then. `false`: it does not come.
    pub async fn is_known(&mut self) -> bool {
        match self.plan.early.take().filter(|early| early.is_pending()) {
            Some(early) => self.to.watch.during(pin!(early.finish())).await == Some(true),
            None => true,
        }
    }

    /// The old answer for the client.
    async fn old(&mut self, ticket: &StoreTicket, status: Status) -> Served {
        let Some(served) = ticket.serve_old(unix_now()) else { return Served::Done(Err(Fail::Answer(502, "SC"))) };
        if status == Status::Stale && self.ex.tried.is_some() {
            // The server has failed, and the client has not: each is counted as what it was.
            access_log::count_question(self.w, self.plan.route, self.ex, rt::now() - self.began);
            let ex = std::mem::replace(self.ex, Exchange::new(0));
            *self.ex = Exchange { bytes_in: ex.bytes_in, times: ex.times, cookies: ex.cookies, ..Exchange::new(0) };
        }
        tell(self.ex, self.plan, self.pages, status);
        let ready = Ready::of(served, status);
        Served::Done(send(self.to.out, &ready, self.plan, self.from.session, self.pages, self.ex).await)
    }

    /// Has the old answer renewed, unless that is being done, or has just failed. (Nor for early data: the next request
    /// does it.)
    fn renew_behind(&self, ticket: &StoreTicket) {
        if ticket.has_just_failed(unix_now()) || self.plan.early.as_ref().is_some_and(|early| early.is_pending()) {
            return;
        }
        if let Some((Some(lead), seat)) = ticket.join(None)
            && let Some(alone) = lead.watch().go_on()
        {
            drop(seat);
            self.template().order(ticket, lead, Some(alone)).begin();
        }
    }

    pub fn template(&self) -> Template {
        let plan = &*self.plan;
        Template {
            w: self.w.clone(),
            site: plan.site,
            route: plan.route,
            head: plan.head.clone(),
            hash_key: plan.hash_key,
            fastcgi: plan.fastcgi.clone(),
            txn: plan.txn.clone(),
            compress: plan.compress.clone(),
            snapshot: plan.snapshot.clone(),
            pinned: Pinned { server: plan.persistence.server, forced: plan.persistence.forced },
            times: plan.times,
            packets: plan.packets,
            peer: self.from.peer,
            client: self.from.client.map(|c| (c.src, c.dst, c.alpn.map(<[u8]>::to_vec))),
            last_server: self.from.last_server,
        }
    }

    /// The servers of `mirror` see what the servers of the route see.
    fn mirror(&self) {
        if let RouteRt::Proxy(route) = &self.w.svc.routes[self.plan.route]
            && let Some(mirror) = route.mirror.as_ref().filter(|_| !self.plan.ours)
        {
            // (All of the request is here: nothing of the copy waits.)
            let _ = mirror.begin(&head_for_all(&self.plan.head, &[]), (BodyKind::None, true), self.plan, &self.from, self.w);
        }
    }

    /// The server has answered to the request of this client, or it has not.
    async fn first(&mut self, ticket: &mut Box<StoreTicket>, take: Taker<Result<Fetched, Box<Exchange>>>, end: Instant) -> First {
        let has_spare = |ticket: &StoreTicket| ticket.old_is_good(Use::Error, unix_now());
        let left = has_spare(ticket).then(|| end.saturating_duration_since(rt::now()));
        let got = {
            let wait = pin!(until(left, take.take()));
            self.to.watch.during(wait).await
        };
        let fetched = match got {
            None => return First::Done(Err(LEFT)),
            // The fetch goes on, and renews the old answer for the next one.
            Some(None) => return First::Old(Status::Stale),
            // It has told everybody what has come of it.
            Some(Some(None)) => return First::Hears,
            Some(Some(Some(Err(ex)))) => {
                self.ex.adopt(*ex);
                return First::Hears;
            }
            Some(Some(Some(Ok(fetched)))) => fetched,
        };
        let mut fetched = fetched;
        self.ex.adopt(*std::mem::replace(&mut fetched.ex, Box::new(Exchange::new(0))));
        let RouteRt::Proxy(route) = &self.w.svc.routes[self.plan.route] else { return First::Asks };
        // (The rules on what goes out may ask for it.)
        self.ex.cache = Some(ticket.status());
        match settle(self.to, self.plan, route, fetched, &self.from, self.pages, self.w, self.ex).await {
            Settled::Failed(status) => {
                if has_spare(ticket) {
                    return First::Old(Status::Stale);
                }
                tell(self.ex, self.plan, self.pages, ticket.status());
                First::Done(Err(Fail::Answer(status, "SH")))
            }
            Settled::Passed(done) => {
                if matches!(done, Err(Fail::Answer(..))) && has_spare(ticket) {
                    return First::Old(Status::Stale);
                }
                tell(self.ex, self.plan, self.pages, ticket.status());
                First::Done(done)
            }
            Settled::Stores(silence) => {
                self.silence = silence;
                First::Hears
            }
            Settled::Renewed => First::Hears,
            Settled::Again => {
                ticket.forget_old();
                First::Asks
            }
        }
    }

    /// Gives the client what comes, as it comes.
    async fn follow(&mut self, ticket: Box<StoreTicket>, coming: Arc<Coming>, seat: Seat, follows: Follows, status: Status) -> Served {
        tell(self.ex, self.plan, self.pages, status);
        let Follows { mut head, part } = follows;
        if status != Status::Hit {
            // It comes from the server, for this client as for the others.
            head.headers.retain(|h| h.name != b"age" || h.value != b"0");
        }
        let is_whole = part.is_some_and(|(from, len)| from == 0 && len == coming.length());
        let flow = Flow::new(seat, part.unwrap_or((0, Some(0))), self.plan.chunks);
        let ready = Ready { head, body: Bytes::Flow(Box::new(flow)), status, client: self.silence };
        let sent = {
            let sending = pin!(send(self.to.out, &ready, self.plan, self.from.session, self.pages, self.ex));
            self.to.watch.during(sending).await.unwrap_or(Err(Fail::Gone("CD")))
        };
        if let (Bytes::Flow(flow), true, true) = (ready.body, is_whole, sent.is_ok()) {
            ticket.keep_copy(&coming, &flow.into_seat(), unix_now());
        }
        Served::Done(sent)
    }
}

/// What has come of the request of the first client.
enum First {
    Done(Result<bool, Fail>),
    /// It gets the old answer, for this reason.
    Old(Status),
    /// What has come of it is for all, and is heard like the others hear it.
    Hears,
    /// The client asks by itself.
    Asks,
}

/// Waits for `work`, for `limit` at most if there is one.
async fn until<T>(limit: Option<Duration>, work: impl Future<Output = T>) -> Option<T> {
    match limit {
        Some(limit) => rt::timeout(limit, pin!(work)).await.ok(),
        None => Some(work.await),
    }
}

/// The request as it goes to the server for all: a GET for the whole answer, without the conditions of the one client,
/// and with ours. (`head` is one of ours: a line for each field.)
fn head_for_all(head: &[u8], conditions: &[(&str, &[u8])]) -> Vec<u8> {
    const OWN: [&[u8]; 4] = [b"if-none-match", b"if-modified-since", b"if-range", b"range"];
    let mut out = Vec::with_capacity(head.len() + 128);
    for (i, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        let name = line.split(|&b| b == b':').next().unwrap_or_default();
        match line.strip_prefix(b"HEAD ") {
            Some(rest) if i == 0 => out.extend_from_slice(&[b"GET ", rest].concat()),
            _ if i == 0 || !OWN.iter().any(|own| name.eq_ignore_ascii_case(own)) => out.extend_from_slice(line),
            _ => {}
        }
    }
    for (name, value) in conditions {
        insert_header(&mut out, name.as_bytes(), value);
    }
    out
}

/// The server that a rule has chosen: whoever the answer is fetched for, it is the one of that server.
#[derive(Clone, Copy)]
struct Pinned {
    server: Option<u64>,
    forced: bool,
}

/// What it takes to ask the server for all, whatever becomes of the client.
pub(super) struct Template {
    pub w: Rc<Worker>,
    pub site: usize,
    pub route: usize,
    /// The request as this client has sent it.
    head: Vec<u8>,
    hash_key: Option<u64>,
    fastcgi: Option<Rc<crate::fastcgi::Asked>>,
    txn: Option<Rc<crate::txn::Txn>>,
    compress: Option<Rc<CompressReq>>,
    snapshot: Option<Rc<ReqSnapshot>>,
    pinned: Pinned,
    times: Times,
    packets: Packets,
    pub peer: Addr,
    /// For a server that wants the PROXY header: the addresses of the client connection, and its protocol.
    client: Option<(Addr, Addr, Option<Vec<u8>>)>,
    last_server: Option<u64>,
}

impl Template {
    /// The plan to ask the server with `head`. `None`: there is no server to ask.
    pub fn plan(&self, head: Vec<u8>) -> Option<Plan> {
        Some(Plan {
            reads: true,
            hash_key: self.hash_key,
            fastcgi: self.fastcgi.clone(),
            txn: self.txn.clone(),
            compress: self.compress.clone(),
            snapshot: self.snapshot.clone(),
            // (The cookie of the client is not for the others.)
            persistence: Persistence { server: self.pinned.server, forced: self.pinned.forced, ignored: true, ..Persistence::default() },
            times: self.times,
            packets: self.packets,
            // (The cache is that of the site that was asked for.)
            site: self.site,
            ..Plan::of_question(&self.w.svc, self.route, head, false)?
        })
    }

    /// The same for the next piece of a file.
    pub fn plan_again(&self) -> Option<Plan> {
        self.plan(self.head.clone())
    }

    pub fn from<'a>(&'a self, session: &'a Session) -> From<'a> {
        let client = self.client.as_ref().map(|(src, dst, alpn)| Client { src: *src, dst: *dst, alpn: alpn.as_deref() });
        From { peer: self.peer, client, session, via: false, first: false, last_server: self.last_server }
    }

    /// `behind`: nobody waits for it from the beginning, for an old answer is being renewed.
    pub fn order(&self, ticket: &StoreTicket, lead: Lead, behind: Option<Alone>) -> Order {
        let (mut fields, range) = (ticket.conditions(), ticket.range());
        let renews = !fields.is_empty();
        fields.extend(range.as_ref().map(|range| ("range", range.as_bytes())));
        Order {
            w: self.w.clone(),
            plan: self.plan(Vec::new()),
            head: head_for_all(&self.head, &fields),
            renews,
            ticket: Box::new(ticket.clone()),
            lead,
            behind,
            peer: self.peer,
            client: self.client.clone(),
            last_server: self.last_server,
        }
    }
}

/// A question to the server for all who want its answer.
pub(super) struct Order {
    w: Rc<Worker>,
    /// `None`: there is no server to ask.
    plan: Option<Plan>,
    head: Vec<u8>,
    renews: bool,
    ticket: Box<StoreTicket>,
    lead: Lead,
    behind: Option<Alone>,
    peer: Addr,
    /// For a server that wants the PROXY header: the addresses of the client connection, and its protocol.
    client: Option<(Addr, Addr, Option<Vec<u8>>)>,
    last_server: Option<u64>,
}

/// The answer of a server, up to its head.
struct Fetched {
    conn: Acquired,
    got: GotHead,
    ex: Box<Exchange>,
    ticket: Box<StoreTicket>,
    lead: Lead,
    renews: bool,
    behind: Option<Alone>,
}

impl Order {
    /// Asks for all, and gives the answer to nobody else.
    pub fn begin(self) {
        self.go(None);
    }

    fn go(self, give: Option<Giver<Result<Fetched, Box<Exchange>>>>) {
        rt::spawn(self.run(give));
    }

    async fn run(self, give: Option<Giver<Result<Fetched, Box<Exchange>>>>) {
        let Order { w, plan, head, renews, ticket, lead, behind, peer, client, last_server } = self;
        let Some(mut plan) = plan else { return };
        let RouteRt::Proxy(route) = &w.svc.routes[plan.route] else { return };
        let snapshot = plan.snapshot.clone();
        let pages = Pages { w: &w, site: plan.site, route: plan.route, snap: snapshot.as_deref() };
        // Not the session of the client: it may have left, and nothing here is about who it is.
        let session = Session::unlisted(peer);
        let client = client.as_ref().map(|(src, dst, alpn)| Client { src: *src, dst: *dst, alpn: alpn.as_deref() });
        let from = From { peer, client, session: &session, via: false, first: false, last_server };
        let began = rt::now();
        let mut ex = Box::new(Exchange::new(head.len()));
        ex.times = Some(plan.times);
        let request = Request { head, sent: 0, body: BodyKind::None, recoded: None, arrived: true, rest: None, whole: true, pace: Pace::default(), copy: RefCell::new(None) };
        let (mut never, mut no_client) = (Leaving::NEVER, NoClient);
        let seats = lead.watch();
        let to = &mut Caller { out: &mut no_client, watch: Watch::new(&mut never, false) };
        let asked = {
            let ask = pin!(attempt::ask(to, &request, &plan, route, from, pages, &mut ex));
            wanted(&seats, behind.is_some(), ask).await
        };
        let count = |ex: &Exchange| access_log::count_question(&w, plan.route, ex, rt::now() - began);
        match asked {
            // Nobody wants it any more.
            None => {
                ex.term = "CH";
                count(&ex);
            }
            Some(Err(fail)) => {
                match fail {
                    // The client is to go to the server itself.
                    Fail::Moved(_) => lead.unshared(true, unix_now()),
                    // There was no room for the fields of this client: that says nothing about the others.
                    Fail::Answer(status, term @ "PR") => {
                        (ex.status, ex.term) = (status, term);
                        lead.unshared(false, unix_now());
                    }
                    Fail::Answer(status, term) => {
                        (ex.status, ex.term) = (status, term);
                        lead.failed(status, unix_now());
                    }
                    Fail::Refused | Fail::Gone(_) => {
                        (ex.status, ex.term) = (503, "SC");
                        lead.failed(503, unix_now());
                    }
                }
                // (With the first client, it is counted as his.)
                let left = match give {
                    Some(give) => give.give(Err(ex)).await,
                    None => Some(Err(ex)),
                };
                if let Some(Err(ex)) = left {
                    count(&ex);
                }
            }
            Some(Ok((conn, got))) => {
                let fetched = Ok(Fetched { conn, got, ex, ticket, lead, renews, behind });
                let left = match give {
                    Some(give) => give.give(fetched).await,
                    None => Some(fetched),
                };
                // The client has left, or there was none: what may be stored is stored all the same.
                if let Some(Ok(mut fetched)) = left {
                    let mut ex = std::mem::replace(&mut fetched.ex, Box::new(Exchange::new(0)));
                    settle(to, &mut plan, route, fetched, &from, pages, &w, &mut ex).await;
                    access_log::count_question(&w, plan.route, &ex, rt::now() - began);
                }
            }
        }
    }
}

/// Does `work` as long as somebody waits for it, and a little longer. `None`: it was given up. `is_behind`: nobody has to
/// wait.
async fn wanted<T>(seats: &Seats, is_behind: bool, mut work: Pin<&mut impl Future<Output = T>>) -> Option<T> {
    let mut alone = None;
    poll_fn(|cx| {
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        if is_behind {
            return Poll::Pending;
        }
        loop {
            match &mut alone {
                None if seats.poll_alone(cx.waker()).is_pending() => return Poll::Pending,
                // (Too many go on for nobody already.)
                None => alone = Some((Box::pin(rt::sleep(ALONE)), seats.go_on())),
                Some((_, None)) => return Poll::Ready(None),
                Some((sleep, Some(_))) => {
                    std::task::ready!(sleep.as_mut().poll(cx));
                    // (Somebody may have come meanwhile.)
                    if seats.is_alone() {
                        return Poll::Ready(None);
                    }
                    alone = None;
                }
            }
        }
    })
    .await
}

/// What has come of an answer.
enum Settled {
    /// It is an error, in the place of which others may give an old answer.
    Failed(u16),
    /// It was for the one client alone, who has it.
    Passed(Result<bool, Fail>),
    /// It is on its way to the cache, for all who wait for it. With how long the client may be silent, if a rule says it.
    Stores(Option<Duration>),
    /// The old one is still good.
    Renewed,
    /// It has to be asked for once more, without conditions.
    Again,
}

/// From the head of an answer on: `to` gets it if it is not for others.
#[allow(clippy::too_many_arguments)]
async fn settle<O: Outlet>(to: &mut Caller<'_, O>, plan: &mut Plan, route: &ProxyRoute, fetched: Fetched, from: &From<'_>, pages: Pages<'_>, w: &Rc<Worker>, ex: &mut Exchange) -> Settled {
    let Fetched { conn, got: GotHead { buf, len }, ticket, lead, renews, behind, .. } = fetched;
    let status = status_of(&buf.as_ref().expect("buffer").as_slice()[..len]);
    let is_error = w.svc.site_caches[plan.site].as_ref().is_some_and(|caches| caches.errors.contains(&status));
    if is_error && ticket.old_is_good(Use::Error, unix_now()) {
        conn.lease.server().passive().report_response(Some(status));
        ex.status = status;
        lead.failed(status, unix_now());
        return Settled::Failed(status);
    }
    plan.in_pieces = ticket.range().is_some();
    (plan.cache_ticket, plan.lead, plan.renews) = (Some(ticket), Some(lead), renews);
    let pace = std::mem::take(&mut plan.pace);
    let answered = Answered { conn: &conn, from, buf, head_len: len, asked: Asked::Whole, idle: plan.times.towards_client(), pace: &pace };
    let passed = respond(to, plan, route, answered, pages, ex).await;
    ex.moved(&conn.server);
    conn.observe(&passed);
    match (plan.lead.take(), &passed) {
        // It was no answer after all.
        (Some(lead), Err(Fail::Answer(status @ 500.., _))) => lead.failed(*status, unix_now()),
        // Whatever a rule has made of it, it was not for the others.
        (Some(lead), _) => lead.unshared(false, unix_now()),
        (None, _) => {}
    }
    (plan.cache_ticket, plan.renews, plan.in_pieces) = (None, false, false);
    let passed = match passed {
        Ok(passed) => passed,
        Err(fail) => return Settled::Passed(Err(fail)),
    };
    match passed.kept {
        None => {
            if passed.server_clean {
                conn.keep(route, w);
            }
            Settled::Passed(Ok(passed.client_open))
        }
        Some(Kept::Useless) => {
            plan.pace = pace;
            Settled::Again
        }
        Some(Kept::Stores(storing)) => {
            plan.pace = pace;
            let client = storing.client;
            rt::spawn(keep(w.clone(), plan.route, conn, *storing, behind));
            Settled::Stores(client)
        }
        Some(Kept::Renews(fields, mut ticket, lead)) => {
            plan.pace = pace;
            if passed.server_clean {
                conn.keep(route, w);
            }
            let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
            match ticket.renew(&ResponseView { status: 304, headers: &fields }, unix_now(), lead) {
                Ok(()) => Settled::Renewed,
                Err(lead) => {
                    ticket.forget_old();
                    if let Some(lead) = lead {
                        lead.unshared(false, unix_now());
                    }
                    Settled::Again
                }
            }
        }
    }
}

/// Reads the body of an answer into the cache.
async fn keep(w: Rc<Worker>, route: usize, conn: Acquired, storing: Storing, behind: Option<Alone>) {
    let RouteRt::Proxy(proxy) = &w.svc.routes[route] else { return };
    let Storing { mut writer, watch: seats, kind, opened, recoder, mut coding, mut buf, limits, silence, reusable, .. } = storing;
    let opened = match (opened, recoder) {
        (Some(state), _) => Some(Opened::go_on(Raw::Server(&conn.server), state)),
        (None, Some(recoder)) => Some(Opened::new(Raw::Server(&conn.server), recoder, buf.replace(rt::buf_pool().get()))),
        (None, None) => None,
    };
    let source = opened.as_ref().map_or(Source::Server(&conn.server), Source::Opened);
    // What comes bit by bit goes on bit by bit, also through a coding.
    let flushes = !matches!(kind, BodyKind::Length(_));
    let mut disk_is_late = false;
    let read = {
        let mut take = async |bytes: &[u8]| {
            let coded = match &mut coding {
                None => None,
                Some(coding) => {
                    let mut out = Vec::new();
                    coding.encode(bytes, &mut out).map_err(|_| BodyError::Coding)?;
                    if flushes {
                        coding.flush(&mut out).map_err(|_| BodyError::Coding)?;
                    }
                    Some(out)
                }
            };
            // (What is not stored any more, and nobody reads, is not worth the way.)
            if !writer.body(coded.as_deref().unwrap_or(bytes)) || (!writer.is_kept() && seats.is_alone()) {
                return Err(BodyError::TooLarge);
            }
            let is_for_disk = seats.is_for_disk();
            if is_for_disk && disk_is_late {
                return Ok(());
            }
            let (limit, began) = (if is_for_disk { DISK } else { PATIENCE }, rt::now());
            while rt::timeout(limit, poll_fn(|cx| seats.poll_room(cx.waker()))).await.is_err() {
                if is_for_disk {
                    disk_is_late = true;
                    break;
                }
                // Who is much slower than the others does not hold them up for ever. One alone holds up nobody.
                if seats.readers() > 1 || rt::now() - began >= silence {
                    seats.outrun();
                }
            }
            Ok(())
        };
        let reading = pin!(read_body(source, &mut buf, kind, &limits, silence.into(), &mut take));
        wanted(&seats, behind.is_some(), reading).await
    };
    let ended: Result<(), Fail> = match read {
        Some(Ok(())) => Ok(()),
        Some(Err(BodyError::Timeout)) => Err(Fail::Gone("sD")),
        Some(Err(BodyError::TooLarge)) | None => Err(Fail::Gone("CD")),
        Some(Err(_)) => Err(Fail::Gone("SD")),
    };
    conn.observe(&ended);
    if ended.is_err() {
        return;
    }
    if let Some(coding) = &mut coding {
        let mut rest = Vec::new();
        if coding.finish(&mut rest).is_err() || !writer.body(&rest) {
            return;
        }
    }
    writer.finish(unix_now());
    let is_clean = reusable && buf.as_ref().is_some_and(|b| b.is_empty()) && opened.as_ref().is_none_or(Opened::is_clean) && !conn.server.has_posted();
    drop(opened);
    if is_clean {
        conn.keep(proxy, &w);
    }
}

/// Nobody: what is not for others is thrown away.
pub(super) struct NoClient;

impl Outlet for NoClient {
    async fn interim(&mut self, _: &Response<'_, '_>) -> Result<(), Gone> {
        Ok(())
    }

    fn start(&mut self, _: &Head<'_>) -> Result<(), ()> {
        Err(())
    }

    async fn relay(&mut self, _: Body<'_>) -> Result<(), BodyError> {
        Err(BodyError::Sink)
    }

    async fn tunnel(&mut self, _: &ServerConn, _: &[u8], _: Patience, _: &Pace, _: &dyn Fn(Way, u64)) {}

    async fn answer(&mut self, _: Vec<u8>, _: bool, _: &Pace) -> Result<(), Gone> {
        Err(Gone)
    }
}

/// One thing from one task to another of the same thread, or back to the first one if the other has gone.
struct Hand<T> {
    thing: Option<T>,
    /// Of whoever waits: first the one that takes it, then the other, until it is taken.
    waker: Option<Waker>,
    /// One of the two has gone.
    is_over: bool,
}

struct Giver<T>(Rc<RefCell<Hand<T>>>);
struct Taker<T>(Rc<RefCell<Hand<T>>>);

fn hand_over<T>() -> (Giver<T>, Taker<T>) {
    let hand = Rc::new(RefCell::new(Hand { thing: None, waker: None, is_over: false }));
    (Giver(hand.clone()), Taker(hand))
}

fn wake<T>(hand: &RefCell<Hand<T>>, change: impl FnOnce(&mut Hand<T>)) {
    let waker = {
        let mut hand = hand.borrow_mut();
        change(&mut hand);
        hand.waker.take()
    };
    waker.into_iter().for_each(Waker::wake);
}

impl<T> Giver<T> {
    /// Waits until it is taken. It comes back if nobody takes it.
    async fn give(self, thing: T) -> Option<T> {
        if self.0.borrow().is_over {
            return Some(thing);
        }
        wake(&self.0, |hand| hand.thing = Some(thing));
        poll_fn(|cx| {
            let mut hand = self.0.borrow_mut();
            if hand.is_over || hand.thing.is_none() {
                return Poll::Ready(hand.thing.take());
            }
            hand.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl<T> Drop for Giver<T> {
    fn drop(&mut self) {
        wake(&self.0, |hand| hand.is_over = true);
    }
}

impl<T> Taker<T> {
    /// `None`: nothing comes.
    async fn take(&self) -> Option<T> {
        poll_fn(|cx| {
            let mut taken = None;
            wake(&self.0, |hand| taken = hand.thing.take());
            let mut hand = self.0.borrow_mut();
            if taken.is_some() || hand.is_over {
                return Poll::Ready(taken);
            }
            hand.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl<T> Drop for Taker<T> {
    fn drop(&mut self) {
        wake(&self.0, |hand| hand.is_over = true);
    }
}
