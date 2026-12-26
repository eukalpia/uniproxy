//! Getting a connection to a server: which server, a kept or a new connection, and what a
//! failed attempt means for the next one.

use std::net::IpAddr;
use std::ops::Deref;
use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::announce::{Announce, Client};
use uniproxy_core::lb::{Lease, Meant, PickError, Picker, Seat, Server, in_line, redispatch_due};
use uniproxy_core::sessions::Session;
use uniproxy_core::upstream::{self, ServerTls, Upstream};
use uniproxy_rt as rt;
use uniproxy_rules::Packets;
use uniproxy_stats::{BackendCounters, BackendId, ThreadStats};

use super::respond::backend_view;
use super::{Ahead, Back, Exchange, Fail, From, Watch};
use crate::decide::{Persistence, Plan, Times};
use crate::fastcgi;
use crate::h2::{Opened, Timing};
use crate::pool::{Keep, MAX_AGE};
use crate::reply::Pages;
use crate::server_conn::ServerConn;
use crate::service::{ProxyRoute, Worker};
use crate::stick::Sticking;
use crate::timeline::Stages;
use crate::trace::{Attempt, Traced, Tracer};

/// How a request chooses its server.
pub(super) struct Choice<'a> {
    pub w: &'a Worker,
    pub route: &'a ProxyRoute,
    pub backend: BackendId,
    pub pages: Pages<'a>,
    pub picker: &'a Picker,
    pub client_ip: Option<IpAddr>,
    /// The client's addresses, for a server that wants the PROXY header.
    pub client: Option<Client<'a>>,
    pub session: &'a Session,
    /// Whose kept connections it may have, besides those that are for everybody.
    pub owner: Option<u64>,
    /// It proves who the connection is that carries it: it does not share one.
    pub signs_in: bool,
    pub hash_key: Option<u64>,
    pub persistence: &'a Persistence,
    /// The stick rules' server, when the route has stick rules.
    pub sticking: Option<&'a Sticking>,
    /// `prefer_last_server`: the number of the server where this client connection went before.
    pub prefer: Option<u64>,
    /// The request asks for another protocol, which only HTTP/1.1 can switch to,
    pub upgrade: bool,
    /// GET or HEAD: what a server with `redirect` does not get.
    pub reads: bool,
    /// except for this one, which has a way over HTTP/2.
    pub websocket: bool,
    /// The servers are of a FastCGI application, which is told this.
    pub fastcgi: Option<&'a Rc<fastcgi::Asked>>,
    pub times: Times,
    pub packets: Packets,
    /// The request's part in a trace, when there is one.
    pub trace: Option<(&'a Tracer, &'a Traced)>,
    /// The request, if it may go to a server with the first message of a new connection.
    pub says: Option<Vec<u8>>,
}

/// Which kept connections a request may take. The server may have closed one in the meantime,
/// and then nothing tells whether it saw the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    /// Any: the request can be sent again.
    Any,
    /// One that is certainly still open at the moment of sending.
    Checked,
    /// None: only a new connection.
    No,
}

/// A place on a server that a request has. It is counted while it has it, as in HAProxy, for the most at
/// once.
pub(super) struct Place {
    lease: Lease,
    stats: Rc<ThreadStats>,
    backend: BackendId,
}

impl Place {
    fn new(lease: Lease, stats: &Rc<ThreadStats>, backend: BackendId) -> Place {
        let place = Place { lease, stats: stats.clone(), backend };
        place.counters(|c| c.place_taken());
        place
    }

    /// Of the backend and of the server.
    fn counters(&self, count: impl Fn(BackendCounters<'_>)) {
        count(self.stats.backend(self.backend));
        if let Some(tally) = self.lease.server().tally() {
            count(self.stats.server(tally));
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.counters(|c| c.session_closed());
    }
}

impl Deref for Place {
    type Target = Lease;

    fn deref(&self) -> &Lease {
        &self.lease
    }
}

/// A connection to a server, for one request.
pub(super) struct Acquired {
    pub server: ServerConn,
    pub lease: Place,
    /// The connection was kept from an earlier request: the server may have closed it.
    pub reused: bool,
    /// The span of this attempt and the fields that the server gets (`tracing`). It ends with the
    /// connection's use for this request.
    pub trace: Option<Box<Attempt>>,
}

impl Acquired {
    /// Tells the server's observer when an exchange failed through the fault of the server
    /// (`S`: it broke off, `s`: it was silent). A response that came has been told already.
    pub fn observe<T>(&self, ended: &Result<T, Fail>) {
        if let Err(Fail::Answer(_, how) | Fail::Gone(how)) = ended
            && how.starts_with(['S', 's'])
        {
            self.lease.server().passive().report_response(None);
        }
        if let Some(attempt) = &self.trace {
            match ended {
                Err(Fail::Answer(_, how) | Fail::Gone(how)) => attempt.failed(how),
                Err(Fail::Refused) => attempt.failed("refused"),
                Ok(_) | Err(Fail::Moved(_)) => {}
            }
        }
    }

    fn new(w: &Worker, server: ServerConn, lease: Place, reused: bool, ex: &mut Exchange) -> Acquired {
        let transport = server.transport();
        if w.svc.log_asks_of_server {
            let view = backend_view(&server, &lease, reused);
            let (cert_chain, sni) = (view.cert_chain.map(<[u8]>::to_vec), view.sni.map(<[u8]>::to_vec));
            let socket = transport.tcp().handle();
            ex.back = Some(Box::new(Back { conn: view.conn, alpn: view.alpn.map(<[u8]>::to_vec), cert_chain, sni, keys: view.keys.cloned(), socket, usage: view.usage }));
        }
        ex.server = Some(transport.addr);
        ex.served_by = Some(lease.server().number());
        ex.fresh = !reused;
        ex.stages.connected = Some(rt::now());
        ex.fate = Some(transport.fate().clone());
        Acquired { server, lease, reused, trace: None }
    }

    /// With the span of the attempt that got it.
    fn traced(mut self, attempt: Option<Box<Attempt>>) -> Acquired {
        self.trace = attempt;
        self
    }

    /// Keeps the connection for another request, after an exchange that ended cleanly. (A
    /// stream of a shared connection needs nothing.)
    pub(super) fn keep(self, route: &ProxyRoute, w: &Worker) {
        if let Some(conn) = self.server.into_idle() {
            let server = self.lease.server();
            let keep = Keep { most: server.idle.spec.most.unwrap_or(route.pool_max_conn), age: idle_age(server, route) };
            w.idle.put(server, conn, rt::now(), keep);
        }
    }
}

/// How long a connection to `server` may wait for a request.
fn idle_age(server: &Server, route: &ProxyRoute) -> Duration {
    server.idle.spec.age.or(route.pool_purge_delay).unwrap_or(MAX_AGE)
}

impl<'a> Choice<'a> {
    pub(super) fn of(plan: &'a Plan, route: &'a ProxyRoute, from: From<'a>, pages: Pages<'a>) -> Choice<'a> {
        Choice {
            w: pages.w,
            route,
            backend: pages.w.svc.backend_ids[plan.route],
            pages,
            picker: pages.w.pickers[plan.route].as_ref().expect("a picker for every proxy route"),
            client_ip: from.peer.ip(),
            client: from.client,
            session: from.session,
            owner: from.owner(plan.proves_connection),
            signs_in: plan.proves_connection,
            hash_key: plan.hash_key,
            persistence: &plan.persistence,
            sticking: plan.sticking.as_deref(),
            prefer: from.last_server.filter(|_| route.prefer_last_server || from.session.prefers_last_server()),
            upgrade: plan.upgrade,
            reads: plan.reads,
            websocket: plan.websocket,
            fastcgi: plan.fastcgi.as_ref(),
            times: plan.times,
            packets: plan.packets,
            trace: pages.w.svc.tracing.as_ref().zip(plan.txn.as_deref().and_then(|t| t.trace.as_deref())),
            says: None,
        }
    }

    /// What a connection to `server` has that not everybody's has, if it is for this request.
    fn announce(&self, server: &Server) -> Option<Announce> {
        let introduction = server.introduction();
        let Pages { w, site, route, snap } = self.pages;
        let announced = match snap.filter(|_| introduction.asks()) {
            Some(snap) => snap.with_ctx(w, site, route, |known| introduction.announce(self.client, Some(&known))),
            None => introduction.announce(self.client, None),
        };
        Announce::marked(announced, self.packets)
    }

    /// The server this request is meant for: that of `use_server`, then of the cookie, then the
    /// first that a stick table has named.
    fn meant(&self, tries: &Tries) -> Option<Seat> {
        let find = |meant| self.picker.find(meant, &tries.avoid, self.persistence.forced);
        // One that has just failed is not insisted on.
        let pinned = self.persistence.server.filter(|&n| tries.last != Some(n)).and_then(|n| find(Meant::Number(n)));
        if pinned.is_some() || tries.redispatch_now() {
            return pinned;
        }
        // These also on retries, unless this retry redispatches.
        let of_cookie = self.persistence.cookie.as_ref().and_then(|c| find(Meant::Cookie(&c.server)));
        of_cookie.or_else(|| self.sticking?.hits().iter().find_map(|&named| find(Meant::Stick(named))))
    }

    /// A server for the next attempt: the one this request is [meant for](Self::meant), then the
    /// last one used, then the balancer's. Waits in the queue when it, or all, are busy.
    async fn server(&self, tries: &Tries, ahead: &mut Ahead) -> Result<Lease, Fail> {
        let picker = self.picker;
        let failure = |e| match e {
            PickError::QueueTimeout => Fail::Answer(503, "sQ"),
            PickError::QueueFull => Fail::Answer(503, "SQ"),
            PickError::NoServer => Fail::Answer(503, "SC"),
        };
        if let Some(server) = self.meant(tries)
            && let pick = picker.wait_for(&server, self.persistence.forced, self.times.in_queue())
            && let Some(l) = in_line(pick, || server.queued(), &mut ahead.server).await.map_err(failure)?
        {
            return Ok(l);
        }
        if let Some(n) = self.prefer.filter(|&n| tries.last != Some(n))
            && let Some(server) = picker.kept_seat(n, &tries.avoid, self.route.max_keep_alive_queue)
            && let pick = picker.wait_for(&server, false, self.times.in_queue())
            && let Some(l) = in_line(pick, || server.queued(), &mut ahead.server).await.map_err(failure)?
        {
            return Ok(l);
        }
        let mut avoid = tries.avoid.clone();
        avoid.extend(tries.last);
        let pick = pin!(picker.pick_wait_keyed(self.client_ip, self.hash_key, &avoid, self.times.in_queue()));
        in_line(pick, || self.route.pool.queued_for_any(), &mut ahead.pool).await.map_err(failure)
    }

    /// A [connection](Self::connection) for a client that may leave before it is there. The request
    /// leaves the queue with it, and no server hears of it.
    pub(super) async fn connection_for(&self, watch: &mut Watch<'_>, tries: &mut Tries, kept: Kept, ex: &mut Exchange) -> Result<Acquired, Fail> {
        let got = {
            let connection = pin!(self.connection(tries, kept, ex));
            watch.during(connection).await
        };
        got.unwrap_or_else(|| Err(Fail::Gone(ex.abandoned())))
    }

    /// A connection to a server; connect failures use up `tries`.
    async fn connection(&self, tries: &mut Tries, kept: Kept, ex: &mut Exchange) -> Result<Acquired, Fail> {
        loop {
            let mut lease = self.server(tries, &mut ex.ahead).await;
            if matches!(lease, Err(Fail::Answer(_, "SC"))) && tries.begin_again() {
                // Every one of them has failed this request. They may all be starting at the moment.
                rt::sleep(self.times.connect.min(Duration::from_secs(1))).await;
                lease = self.server(tries, &mut ex.ahead).await;
            }
            let stays = ex.stages.queued.is_some() && ex.stages.connected.is_none();
            match &lease {
                Ok(l) if stays && tries.last == Some(l.server().number()) => {}
                Err(Fail::Answer(_, "SC")) => {} // there was nothing to wait for
                _ => ex.stages = Stages { queued: Some(rt::now()), ..Stages::default() },
            }
            let lease = Place::new(lease?, &self.w.stats, self.backend);
            let server = lease.server();
            self.session.asks(server);
            ex.retries = tries.used;
            ex.tried = Some(lease.seat().clone());
            ex.redispatched |= tries.last.is_some_and(|n| n != server.number());
            if let Some(place) = server.redirect.as_ref().filter(|_| self.reads) {
                return Err(Fail::Moved(place.clone()));
            }
            let http2 = server.http2 && !self.upgrade;
            let attempt = self.trace.and_then(|(tracer, traced)| traced.attempt(tracer, self.pages.route, server.addr()).map(Box::new));
            // A connection that announced another client is no use to this one.
            let proxy = self.announce(server);
            // A shared connection is safe for every request: when the server closes it, it says
            // which requests it has not looked at.
            if http2
                && !self.signs_in
                && let Some(call) = self.w.sessions.join(server, proxy.clone())
            {
                return Ok(Acquired::new(self.w, ServerConn::http2(call), lease, true, ex).traced(attempt));
            }
            if kept != Kept::No
                && let Some(c) = self.w.idle.take(server, rt::now(), kept == Kept::Checked, (self.owner, self.session.prefers_last_server()), proxy.as_ref())
            {
                return Ok(Acquired::new(self.w, self.alone(c), lease, true, ex).traced(attempt));
            }
            // Boxed: most requests find a connection that is open.
            let limit = self.times.connect;
            let opened = if http2 {
                Box::pin(self.w.sessions.connect(server, proxy, self.signs_in, limit, self.timing(server))).await
            } else if self.websocket && server.http2 && !server.websocket_h1 {
                Box::pin(self.w.sessions.connect_websocket(server, proxy, self.signs_in, limit, self.timing(server))).await
            } else if let Some(request) = self.says.as_ref().filter(|_| server.tls.as_ref().is_some_and(ServerTls::takes_early_data)) {
                Box::pin(upstream::connect_saying(server, proxy, limit, request.clone())).await.into()
            } else {
                Box::pin(upstream::connect_http1(server, proxy, limit)).await.into()
            };
            let (conn, reused) = match opened {
                Opened::Http2 { call, reused } => (ServerConn::http2(call), reused),
                Opened::Http1(c) => (self.alone(c), false),
                Opened::Failed(why) => {
                    if let Some(attempt) = attempt {
                        attempt.failed("connect_error");
                    }
                    // The log names the server that could not be reached, as HAProxy's does.
                    ex.server = Some(server.addr());
                    if let Some(why) = why {
                        // It is not down because a client has no address that it can be shown.
                        if !rt::failed_here(&why) {
                            server.passive().report_connect(false);
                        }
                        server.unreachable(&why);
                    }
                    if !(self.route.retry_on.conn_failure && tries.left()) {
                        return Err(Fail::Answer(503, "SC"));
                    }
                    let pinned = self.is_pinned(&lease);
                    if self.missed(tries, &lease) || (pinned && !tries.redispatch_now()) {
                        // The same one again, which would mostly fail in the same way at once. (HAProxy
                        // waits as long. Nobody else has to wait for this place meanwhile.)
                        drop(lease);
                        rt::sleep(self.times.connect.min(Duration::from_secs(1))).await;
                    }
                    continue;
                }
            };
            if !reused {
                server.passive().report_connect(true);
            }
            return Ok(Acquired::new(self.w, conn, lease, reused, ex).traced(attempt));
        }
    }

    /// A connection that carries this request only.
    fn alone(&self, conn: Upstream) -> ServerConn {
        match self.fastcgi {
            None => ServerConn::http1(conn),
            Some(asked) => ServerConn::fastcgi(fastcgi::Call::new(conn, asked.clone(), self.w.svc.opts.max_response_head)),
        }
    }

    fn timing(&self, server: &Server) -> Timing {
        Timing {
            epoch: self.w.svc.epoch,
            max_idle: idle_age(server, self.route),
            write_timeout: self.w.svc.opts.write_timeout,
            ping_every: server.idle_ping,
        }
    }

    /// Records that the attempt at the server of `lease` has failed. The only server is not avoided from now
    /// on, there is nothing else to pick: `true` then.
    pub(super) fn missed(&self, tries: &mut Tries, lease: &Lease) -> bool {
        let server = lease.server();
        let alone = server.pool().is_some_and(|p| p.servers().iter().filter(|s| s.usable()).count() <= 1);
        if alone {
            tries.spent();
        } else {
            tries.failed(server.number(), self.is_pinned(lease));
        }
        alone
    }

    /// Whether `lease` is for the server the client's cookie names, or the one a stick match
    /// found. Such a server stays the target of the retries, unless one of them redispatches.
    pub(super) fn is_pinned(&self, lease: &Lease) -> bool {
        self.persistence.cookie.as_ref().is_some_and(|c| lease.server().cookie_id().is_some_and(|id| *id == *c.server))
            || self.sticking.is_some_and(|st| st.found(lease.server()))
    }
}

/// The attempts of one request beyond the first (`retries`), and where they failed: the numbers
/// of the servers.
#[derive(Debug)]
pub(super) struct Tries {
    used: u32,
    max: u32,
    avoid: Vec<u64>,
    last: Option<u64>,
    /// `option redispatch` interval (`None`: off).
    redispatch: Option<i32>,
}

impl Tries {
    pub(super) fn new(max: u32, redispatch: Option<i32>) -> Tries {
        Tries { used: 0, max, avoid: Vec::new(), last: None, redispatch }
    }

    pub(super) fn left(&self) -> bool {
        self.used < self.max
    }

    /// Avoids nobody any more. `false`: it did not anyway.
    fn begin_again(&mut self) -> bool {
        self.last = None;
        !std::mem::take(&mut self.avoid).is_empty()
    }

    /// Whether the next attempt leaves the cookie's server. The first one never does.
    fn redispatch_now(&self) -> bool {
        self.used > 0 && self.redispatch.is_some_and(|n| redispatch_due(n, self.used, self.max))
    }

    /// An attempt that failed where no other server could have been picked: it uses up one
    /// retry, and the server stays the one to try.
    fn spent(&mut self) {
        self.used += 1;
    }

    /// Records a failed attempt on the server with this number. The balancer avoids it from now on; the
    /// cookie's server stays the target unless the next attempt redispatches (HAProxy: retries
    /// stay on the same server).
    fn failed(&mut self, server: u64, on_cookie: bool) {
        self.used += 1;
        self.last = Some(server);
        if !on_cookie || self.redispatch_now() {
            self.avoid.push(server);
        }
    }
}
