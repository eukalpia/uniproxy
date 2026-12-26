//! L4 (TCP) proxying: accept, optional PROXY header in, pick a server with retries,
//! optional PROXY header out, then forward bytes both ways.

use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_acl::conv::Scratch;
use uniproxy_buf::Buf;
use uniproxy_config::model::{AcceptProxy, ProxyProtocol};
use uniproxy_rt::{self as rt, AsyncStream, Flow, Leaving, LocalAccept, TcpStream};
use uniproxy_tls::{Conn, TlsStream};

use crate::announce::{Announce, Client};
use crate::gate::{Gate, Open};
use crate::lb::{Lease, PickError, Picker, Stay, in_line};
use crate::meter::Meter;
use crate::pace::{Pace, Way};
use crate::pipe::{End, Patience, pipe_after, pipe_at};
use crate::tcp_response;
use crate::client_ctx::{ClientCtx, Wire};
use crate::front_rules::Guest;
use crate::greeting::{ClientTls, Ends, Greeting, handshake_error, read_greeting};
use crate::sessions::{Door, Session};
use crate::stick::rules::{self, Sticking};
use crate::tcp_pins::Persist;
use crate::proxy_protocol::Tlvs;
use crate::tcp_rules::{self, NoInfo, Place, TcpRules, Then, Tuning};
use crate::visit::{Journal, Reported, Visit};

/// PROXY protocol version sent to servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SendProxy {
    #[default]
    Off,
    V1,
    V2,
}

impl From<ProxyProtocol> for SendProxy {
    fn from(p: ProxyProtocol) -> SendProxy {
        match p {
            ProxyProtocol::Off => SendProxy::Off,
            ProxyProtocol::V1 => SendProxy::V1,
            ProxyProtocol::V2 => SendProxy::V2,
        }
    }
}

/// The TLS side of a listener.
#[derive(Clone)]
pub struct Handshake {
    pub config: uniproxy_tls::ListenerTls,
    /// The crt-list lines of the listener, when it has some: a name that one of them takes uses its
    /// group's configuration (see [`Handshake::config_for`]).
    pub crt: Option<std::sync::Arc<uniproxy_tls::CrtRouter>>,
    /// Time allowed for it.
    pub limit: Duration,
}

impl Handshake {
    /// The configuration of a handshake that asks for `sni`: the listener's own, or the group of the
    /// crt-list line that takes the name. A client that asks for a line's certificate is asked for it
    /// by that group's configuration, so the handshake alone decides.
    pub fn config_for(&self, sni: Option<&str>) -> std::sync::Arc<uniproxy_tls::ServerConfig> {
        match self.crt.as_ref().and_then(|r| r.claim(sni)) {
            Some((_, cfg)) => cfg,
            None => self.config.get(),
        }
    }
}

impl TcpProxyConfig {
    /// The listener's own tuning: what the default pool uses, and what a route without its own
    /// values would take.
    fn tuning(&self) -> Tuning {
        Tuning { connect_timeout: self.connect_timeout, queue_timeout: self.queue_timeout, retries: self.retries, abort_on_close: self.abort_on_close, patience: self.patience }
    }
}

impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Handshake(within {:?})", self.limit)
    }
}

/// Settings of one TCP listener, as seen by one thread.
#[derive(Debug, Clone)]
pub struct TcpProxyConfig {
    pub connect_timeout: Duration,
    /// Wait for a free server when all are at `max_connections`.
    pub queue_timeout: Duration,
    /// How long the client and the server may be silent.
    pub patience: Patience,
    /// Extra attempts on other servers after a failed connect.
    pub retries: u32,
    /// A client that ends its side before it has a server is given up (HAProxy `option
    /// abortonclose`). Otherwise it still gets one: it may have said all it has to say.
    pub abort_on_close: bool,
    /// Expect a PROXY protocol header from the client before anything else, and take no other clients.
    pub accept_proxy: AcceptProxy,
    /// The clients speak TLS, which ends here (HAProxy `bind ... ssl`).
    pub tls: Option<Handshake>,
    /// The frontend: its limit on connections, and whether it accepts at all.
    pub gate: Arc<Gate>,
    /// Time allowed for the client's PROXY header to arrive.
    pub proxy_header_timeout: Duration,
    /// `tcp_request` rules of the listener.
    pub rules: Option<std::sync::Arc<TcpRules>>,
    /// The stick tables of the process, for the rules and the log. `None`: it has none.
    pub stick: Option<crate::stick::Shared>,
}

/// Accept loop of one listener on the current thread. Runs until accepting fails
/// for good (listener closed). `journal` is told about every client that was not turned away by
/// a `connection` rule.
pub async fn serve(accept: LocalAccept, picker: Picker, cfg: Rc<TcpProxyConfig>, meter: Meter, journal: Option<Journal>) {
    serve_pools(accept, vec![picker], cfg, meter, journal).await
}

/// As [`serve`], for a listener with routes: `pickers` has the default pool first, then one for
/// each route, in the order of the rules.
pub async fn serve_pools(accept: LocalAccept, pickers: Vec<Picker>, cfg: Rc<TcpProxyConfig>, meter: Meter, journal: Option<Journal>) {
    serve_and_pass(accept, pickers, cfg, meter, journal, None).await
}

/// A client that another part of the process takes over from a TCP listener (`pass`). Nothing has been
/// answered yet.
pub struct Passed {
    pub client: TcpStream,
    /// Its place at the listener. It has it until it gets one where it goes.
    pub place: Open,
    /// The client and the address it connected to, as its PROXY header or a rule says.
    pub ends: Ends,
    /// The fields of its PROXY header, if there was one.
    pub announced: Option<Tlvs>,
    /// The bytes that have been read from it already.
    pub early: Vec<u8>,
}

/// Takes a client over for the address with this number, once there is a place for it there: until then it is one of
/// the clients of the listener, which gives up waiting by dropping this. False: that address takes nobody any more.
pub type PassOn = Rc<dyn Fn(usize, Passed) -> Pin<Box<dyn Future<Output = bool>>>>;

/// As [`serve_pools`], for a listener that may give clients on to `pass`.
pub async fn serve_and_pass(accept: LocalAccept, pickers: Vec<Picker>, cfg: Rc<TcpProxyConfig>, meter: Meter, journal: Option<Journal>, pass: Option<PassOn>) {
    let (pickers, door) = (Rc::new(pickers), Door::of(&cfg.gate));
    let _alive = rt::AcceptLoop::enter();
    while let Some((client, peer)) = accept.accept_until_shutdown().await {
        let connected = meter.connected();
        // `tcp-request connection` rules come before anything is read or kept: they are there to
        // make a flood cheap, so whom they turn away gets no line in the log either.
        let mut guest = Guest::new(Ends { client: peer, local: client.bound_to() }, cfg.stick.as_ref());
        let welcome = || match &cfg.rules {
            _ if !cfg.accept_proxy.takes(peer) => Err(rt::Parting::Close),
            Some(rules) => rules.front.on_connection(&Place { gate: &cfg.gate, pool: pickers[0].pool(), meter: &meter }, Wire::New(&client), &mut guest),
            None => Ok(()),
        };
        let place = match cfg.gate.enter_if(welcome).await {
            Ok(place) => place,
            Err(how) => {
                // The `do-log` calls of the rules are still written; the line of the connection is not.
                if let Some(journal) = journal.as_ref().filter(|_| !guest.asked.is_empty()) {
                    let session = Session::begin(&door, &client, guest.ends.client);
                    let mut visit = Reported::new(guest, session, Some(journal.clone()));
                    visit.refused = true;
                }
                client.handle().part(how);
                meter.denied();
                continue;
            }
        };
        let session = Session::begin(&door, &client, guest.ends.client);
        let (pickers, cfg, meter, journal, pass) = (pickers.clone(), cfg.clone(), meter.clone(), journal.clone(), pass.clone());
        rt::spawn(async move {
            let (mut place, _connected) = (Some(place), connected);
            let expects_proxy = cfg.accept_proxy.is_on() || guest.expects_proxy;
            let visit = Reported::new(guest, session.clone(), journal);
            // Dropped where it is when the session is killed: that is logged as such.
            session.unless_killed(pin!(handle(client, visit, expects_proxy, &pickers, &cfg, &meter, (&mut place, pass.as_ref())))).await;
        });
    }
}

async fn handle(client: TcpStream, mut visit: Reported, expects_proxy: bool, pickers: &[Picker], cfg: &TcpProxyConfig, meter: &Meter, (place, pass): (&mut Option<Open>, Option<&PassOn>)) {
    let stick = visit.stick.clone();
    let at = Place { gate: &cfg.gate, pool: pickers[0].pool(), meter };
    // 1. Who the client really is.
    let mut early = None;
    if expects_proxy {
        let Greeting { ends, tlvs, rest } = match read_greeting(&client, None, visit.ends, cfg.proxy_header_timeout).await {
            Ok(greeting) => greeting,
            Err(e) => {
                visit.failed(e);
                return meter.bad_client();
            }
        };
        (visit.ends, visit.announced, early) = (ends, Some(tlvs), rest);
        visit.session.is_of(ends.client);
    }
    let client = match &cfg.tls {
        None => Conn::Plain(client),
        Some(tls) => {
            let client = match TlsStream::accept_with(client, early.take(), |sni| tls.config_for(sni), tls.limit).await {
                Ok(client) => client,
                Err(e) => {
                    visit.failed(handshake_error(&e));
                    return meter.bad_client();
                }
            };
            visit.tls = Some(ClientTls::of(&client));
            Conn::Tls(client)
        }
    };
    // Goes before the client does: the journal may ask for the state of its connection.
    let mut visit = visit;
    visit.greeted = visit.since.elapsed();
    visit.session.works();

    // 2. `tcp-request session` and `content` rules, on the real client address; content
    //    rules may read the first bytes (they go to the server first).
    let mut data = early.map(|b: Buf| b.as_slice().to_vec()).unwrap_or_default();
    let pace = Pace::default();
    if let Some(r) = &cfg.rules
        && let Err(how) = tcp_rules::on_session_and_content(r, &at, &client, &mut visit, &pace, &mut data).await
    {
        visit.session.part(how);
        visit.end = "PR";
        meter.denied();
        return;
    }

    // 2a. Implicit SPOE `on-switching-rules`, before choosing the pool.
    if let Some(r) = &cfg.rules
        && !r.switching.is_empty()
        && let Err(how) = tcp_rules::on_switching(r, &at, &client, &mut visit, &data).await
    {
        visit.session.part(how);
        visit.end = "PR";
        meter.denied();
        return;
    }

    // 2b. The pool: the first route whose condition holds, else the default one. Without routes
    //     this is one check and no evaluation.
    let idx = match &cfg.rules {
        Some(r) if r.routed() => {
            let ctx = ClientCtx { payload: Some(&data), ..tcp_rules::seen(&at, &visit) };
            r.choose(&ctx, &mut Scratch::default())
        }
        _ => 0,
    };
    visit.pool = idx;
    let tuning = match cfg.rules.as_ref().and_then(|r| r.pools[idx].tuning) {
        Some(own) => own,
        None => cfg.tuning(),
    };
    match cfg.rules.as_ref().and_then(|r| r.pools[idx].instead.as_ref()) {
        None => {}
        Some(Then::Return(format)) => {
            let mut text = Vec::new();
            let ctx = ClientCtx { payload: Some(&data), ..tcp_rules::seen(&at, &visit) };
            format.render_raw(&ctx, &NoInfo, &mut Scratch::default(), &mut text);
            visit.end = "LR";
            // Boxed: few listeners do that.
            return Box::pin(tell(&client, &visit, text)).await;
        }
        Some(Then::Pass(to)) => {
            // (The configuration has refused one with TLS.)
            let (Conn::Plain(client), Some(pass), Some(place)) = (client, pass, place.take()) else { return };
            let mut leaving = client.leaving();
            let passed = Passed { client, place, ends: visit.ends, announced: visit.announced.take(), early: data };
            visit.end = "KQ";
            // It waits there as it would for a server.
            let taken = rt::timeout(tuning.queue_timeout, pin!(leaving.unless(pin!(pass(*to, passed))))).await;
            match taken {
                // Whoever has taken it over writes the lines about it.
                Ok(Some(true)) => visit.refused = true,
                Ok(Some(false)) => visit.end = "SC",
                Ok(None) => {
                    visit.end = "CQ";
                    meter.abandoned(None);
                }
                Err(_) => visit.end = "sQ",
            }
            return;
        }
    }
    let picker = &pickers[idx];
    // The route's sessions are counted in the route's own backend.
    let meter = meter.pool(idx);
    let at = Place { gate: &cfg.gate, pool: picker.pool(), meter };

    // 3. A server that accepts the connection: the one that the client's entry names, if it can
    //    take it, otherwise the balancer's.
    let persistence = persistence(cfg, idx, &at, &visit, &data);
    let persist = persistence.as_ref().map(|(p, _, _)| p.clone()).unwrap_or_default();
    visit.queued = Some(visit.since.elapsed().saturating_sub(visit.greeted));
    let found = {
        let mut leaving = if tuning.abort_on_close { client.leaving() } else { Leaving::NEVER };
        let connecting = pin!(connect_with_retries(at, picker, &mut visit, &tuning, !data.is_empty(), &persist));
        leaving.unless(connecting).await
    };
    let Some(found) = found else {
        visit.end = if visit.end == "KQ" { "CQ" } else { "CC" };
        return meter.abandoned(visit.server.as_deref().map(Arc::as_ref));
    };
    let Some((server, lease, took)) = found else { return };
    if let Some((_, stores, now)) = persistence.filter(|_| !lease.server().non_stick()) {
        stores.commit(lease.server(), now);
    }
    visit.to_server = Some(server.tcp().handle());
    if let Some(r) = &cfg.rules
        && !r.on_server.is_empty()
    {
        tcp_rules::on_server_session(r, &at, &client, &mut visit, &data).await;
    }
    let session = meter.session(lease.seat(), took);

    // 4. The bytes already read from the client.
    let read = data.len() as u64;
    pace.turn(Way::Up, data.len(), |_| {}).await;
    if !tcp_rules::send_head(&server, data).await {
        visit.end = server.fate().end("SD");
        return;
    }
    let moved = |way, n| {
        let sum = if way == Way::Up { &visit.up } else { &visit.down };
        sum.set(sum.get() + n);
        session.moved(way, n);
        // HAProxy counts the bytes as they move, so a long connection shows them while it runs.
        if let Some(s) = &stick {
            if way == Way::Up { s.count_bytes(n, 0) } else { s.count_bytes(0, n) }
        }
    };
    moved(Way::Up, read);

    // 5. Forward until done. `lease` keeps the server's active count until here.
    let end = match cfg.rules.as_ref().filter(|r| !r.response.is_empty()) {
        None => pipe_at(&client, &server, tuning.patience, &pace, moved).await.end,
        // Boxed: few listeners look at what the server says.
        Some(r) => {
            let first = async |flow: &Flow| tcp_response::on_first_bytes(r, &at, (&client, &server), &visit, &pace, flow).await;
            Box::pin(pipe_after(&client, &server, tuning.patience, &pace, first, moved)).await.end
        }
    };
    if matches!(end, End::ClientLost | End::ServerLost) {
        session.broken(end == End::ClientLost);
    }
    drop(lease);
    visit.end = match end {
        End::Closed => "--",
        End::ClientIdle => "cD",
        End::ServerIdle => "sD",
        End::ClientLost => "CD",
        End::ServerLost => server.fate().end("SD"),
        End::Refused => {
            meter.denied();
            "PD"
        }
    };
    drop(visit); // while both connections are there
}

/// The time for a text to a client, and what it may still say while it leaves.
const TO_TELL: Duration = Duration::from_secs(5);
const TO_LEAVE: Duration = Duration::from_secs(1);
const LAST_WORDS: usize = 64 * 1024;

/// Sends `text` and ends the connection.
async fn tell(client: &Conn, visit: &Visit, text: Vec<u8>) {
    let len = text.len() as u64;
    let told = async {
        client.send_all(Buf::from_vec(text)).await.0?;
        client.shutdown_write().await
    };
    if !matches!(rt::timeout(TO_TELL, pin!(told)).await, Ok(Ok(()))) {
        return;
    }
    visit.down.set(len);
    // A connection that is closed while bytes of the client wait in it is reset, and the text may be lost.
    let leaves = async {
        let (mut buf, mut said) = (rt::small_buf_pool().get(), 0);
        while said < LAST_WORDS {
            buf.clear();
            let (got, back) = client.recv(buf).await;
            buf = back;
            match got {
                Ok(n @ 1..) => said += n,
                _ => return,
            }
        }
    };
    let _ = rt::timeout(TO_LEAVE, pin!(leaves)).await;
}

/// What the `stick` rules and the pins of a connection say before a server is chosen: its
/// [`Persist`], what to store once a server has taken it, and the clock of the tables. `None`
/// when the listener has neither.
fn persistence(cfg: &TcpProxyConfig, idx: usize, at: &Place<'_>, visit: &Visit, data: &[u8]) -> Option<(Persist, Sticking, u64)> {
    let pool = &cfg.rules.as_ref()?.pools[idx];
    if pool.sticks.is_none() && pool.pins.is_none() {
        return None;
    }
    let epoch = cfg.stick.as_ref().map_or_else(Instant::now, |s| s.epoch);
    let now = rules::clock(epoch);
    let ctx = ClientCtx { payload: Some(data), ..tcp_rules::seen(at, visit) };
    let mut scratch = Scratch::default();
    let stored = match &pool.sticks {
        Some(sticks) => sticks.on_request(&ctx, &mut scratch, now),
        None => Sticking::default(),
    };
    let stick = stored.hits().first().copied();
    let persist = match &pool.pins {
        Some(pins) => pins.of(&ctx, &mut scratch, stick),
        None => Persist::of_stick(stick),
    };
    Some((persist, stored, now))
}

/// Tries up to `1 + retries` servers, never the same server twice for one client, except when there is no
/// other: that one is tried again after a wait of `min(1s, connect timeout)` (HAProxy). `begins`: there
/// are bytes of the client for the server. `persist`: the server the connection is meant for, which
/// an attempt takes if it can. Also says how long it took to connect.
async fn connect_with_retries(
    at: Place<'_>,
    picker: &Picker,
    visit: &mut Reported,
    tuning: &Tuning,
    begins: bool,
    persist: &Persist,
) -> Option<(crate::upstream::Upstream, Lease, Duration)> {
    let mut avoid: Vec<u64> = Vec::new();
    let stay = Stay { limit: tuning.queue_timeout, priority: visit.priority };
    for attempt in 0..=tuning.retries {
        (visit.end, visit.retries) = ("KQ", attempt);
        let started = Instant::now();
        let mut ahead = 0;
        let kept = persist.lease(picker, attempt, tuning.retries, &avoid, stay).await;
        let picked = match kept {
            Ok(Some(lease)) => Ok(lease),
            Err(e) => Err(e),
            Ok(None) => {
                let pick = picker.pick_wait_keyed(visit.ends.client.ip(), persist.key(), &avoid, stay);
                in_line(pick, || picker.pool().queued_for_any(), &mut ahead).await
            }
        };
        visit.ahead = ahead;
        visit.queued = Some(visit.queued.unwrap_or_default() + started.elapsed());
        let lease = match picked {
            Ok(lease) => lease,
            Err(e) => {
                visit.end = match e {
                    PickError::QueueTimeout => "sQ",
                    PickError::QueueFull => "SQ",
                    PickError::NoServer => "SC",
                };
                return None;
            }
        };
        let server = lease.server();
        (visit.end, visit.server) = ("KC", Some(lease.seat().clone()));
        visit.session.asks(server);
        let started = Instant::now();
        let alpn = visit.tls.as_ref().and_then(|t| t.alpn.as_deref());
        let client = visit.ends.local.map(|dst| Client { src: visit.ends.client, dst, alpn });
        let announced = server.introduction().announce(client, Some(&tcp_rules::seen(&at, visit)));
        let announced = Announce::marked(announced, visit.packets);
        let connected = crate::upstream::connect_with(server, server.tls.as_ref(), announced, tuning.connect_timeout, begins).await;
        visit.connect = Some(visit.connect.unwrap_or_default() + started.elapsed());
        match connected {
            Ok(s) => {
                visit.end = "KD";
                return Some((s, lease, started.elapsed()));
            }
            Err(e) => {
                visit.end = if e.kind() == std::io::ErrorKind::TimedOut { "sC" } else { "SC" };
                server.unreachable(&e);
                at.meter.unreachable(server, attempt < tuning.retries);
                let alone = !picker.pool().servers().iter().any(|s| s.usable() && s.number() != server.number());
                if alone && attempt < tuning.retries {
                    // The wait is a timer in this task: a client that leaves ends it.
                    rt::sleep(tuning.connect_timeout.min(Duration::from_secs(1))).await;
                } else {
                    avoid.push(server.number());
                }
            }
        }
    }
    None
}
