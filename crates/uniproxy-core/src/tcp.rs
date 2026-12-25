//! L4 (TCP) proxying: accept, optional PROXY header in, pick a server with retries,
//! optional PROXY header out, then forward bytes both ways.

use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_config::model::{AcceptProxy, ProxyProtocol};
use uniproxy_rt::{self as rt, AsyncStream, Leaving, LocalAccept, TcpStream};
use uniproxy_tls::{Conn, TlsStream};

use crate::announce::{Announce, Client};
use crate::gate::Gate;
use crate::lb::{Lease, PickError, Picker, in_line};
use crate::meter::Meter;
use crate::pace::{Pace, Way};
use crate::pipe::{End, Patience, pipe_at};
use crate::client_ctx::Wire;
use crate::front_rules::Guest;
use crate::greeting::{ClientTls, Ends, Greeting, handshake_error, read_greeting};
use crate::sessions::{Door, Session};
use crate::tcp_rules::{self, Place, TcpRules};
use crate::visit::{Journal, Reported};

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
    let (picker, door) = (Rc::new(picker), Door::of(&cfg.gate));
    let _alive = rt::AcceptLoop::enter();
    while let Some((client, peer)) = accept.accept_until_shutdown().await {
        let connected = meter.connected();
        // `tcp-request connection` rules come before anything is read or kept: they are there to
        // make a flood cheap, so whom they turn away gets no line in the log either.
        let mut guest = Guest::new(Ends { client: peer, local: client.bound_to() }, cfg.stick.as_ref());
        let welcome = || match &cfg.rules {
            _ if !cfg.accept_proxy.takes(peer) => Err(rt::Parting::Close),
            Some(rules) => rules.front.on_connection(&Place { gate: &cfg.gate, pool: picker.pool(), meter: &meter }, Wire::New(&client), &mut guest),
            None => Ok(()),
        };
        let place = match cfg.gate.enter_if(welcome).await {
            Ok(place) => place,
            Err(how) => {
                client.handle().part(how);
                meter.denied();
                continue;
            }
        };
        let session = Session::begin(&door, &client, guest.ends.client);
        let (picker, cfg, meter, journal) = (picker.clone(), cfg.clone(), meter.clone(), journal.clone());
        rt::spawn(async move {
            let (_place, _connected) = (place, connected);
            let expects_proxy = cfg.accept_proxy.is_on() || guest.expects_proxy;
            let visit = Reported::new(guest, session.clone(), journal);
            // Dropped where it is when the session is killed: that is logged as such.
            session.unless_killed(pin!(handle(client, visit, expects_proxy, &picker, &cfg, &meter))).await;
        });
    }
}

async fn handle(client: TcpStream, mut visit: Reported, expects_proxy: bool, picker: &Picker, cfg: &TcpProxyConfig, meter: &Meter) {
    let stick = visit.stick.clone();
    let at = Place { gate: &cfg.gate, pool: picker.pool(), meter };
    // 1. Who the client really is.
    let mut early = None;
    if expects_proxy {
        let Greeting { ends, tlvs, rest } = match read_greeting(&client, visit.ends, cfg.proxy_header_timeout).await {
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

    // 3. A server that accepts the connection.
    visit.queued = Some(visit.since.elapsed().saturating_sub(visit.greeted));
    let found = {
        let mut leaving = if cfg.abort_on_close { client.leaving() } else { Leaving::NEVER };
        let connecting = pin!(connect_with_retries(at, picker, &mut visit, cfg, !data.is_empty()));
        leaving.unless(connecting).await
    };
    let Some(found) = found else {
        visit.end = if visit.end == "KQ" { "CQ" } else { "CC" };
        return meter.abandoned(visit.server.as_deref().map(Arc::as_ref));
    };
    let Some((server, lease, took)) = found else { return };
    visit.to_server = Some(server.tcp().handle());
    let session = meter.session(lease.seat(), took);
    let moved = |way, n| {
        let sum = if way == Way::Up { &visit.up } else { &visit.down };
        sum.set(sum.get() + n);
        session.moved(way, n);
        // HAProxy counts the bytes as they move, so a long connection shows them while it runs.
        if let Some(s) = &stick {
            if way == Way::Up { s.count_bytes(n, 0) } else { s.count_bytes(0, n) }
        }
    };

    // 4. The bytes already read from the client.
    let read = data.len() as u64;
    pace.turn(Way::Up, data.len(), |_| {}).await;
    if !tcp_rules::send_head(&server, data).await {
        visit.end = server.fate().end("SD");
        return;
    }
    moved(Way::Up, read);

    // 5. Forward until done. `lease` keeps the server's active count until here.
    let end = pipe_at(&client, &server, cfg.patience, &pace, moved).await.end;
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
    };
    drop(visit); // while both connections are there
}

/// Tries up to `1 + retries` servers, never the same server twice for one client. `begins`: there
/// are bytes of the client for the server. Also says how long it took to connect.
async fn connect_with_retries(
    at: Place<'_>,
    picker: &Picker,
    visit: &mut Reported,
    cfg: &TcpProxyConfig,
    begins: bool,
) -> Option<(crate::upstream::Upstream, Lease, Duration)> {
    let mut avoid: Vec<u64> = Vec::new();
    for attempt in 0..=cfg.retries {
        (visit.end, visit.retries) = ("KQ", attempt);
        let started = Instant::now();
        let mut ahead = 0;
        let pick = picker.pick_wait(visit.ends.client.ip(), &avoid, cfg.queue_timeout);
        let picked = in_line(pick, || picker.pool().queued_for_any(), &mut ahead).await;
        visit.ahead = ahead;
        visit.queued = Some(visit.queued.unwrap_or_default() + started.elapsed());
        let lease = match picked {
            Ok(lease) => lease,
            Err(e) => {
                visit.end = if e == PickError::QueueTimeout { "sQ" } else { "SC" };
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
        let connected = crate::upstream::connect_with(server, server.tls.as_ref(), announced, cfg.connect_timeout, begins).await;
        visit.connect = Some(visit.connect.unwrap_or_default() + started.elapsed());
        match connected {
            Ok(s) => {
                visit.end = "KD";
                return Some((s, lease, started.elapsed()));
            }
            Err(e) => {
                visit.end = if e.kind() == std::io::ErrorKind::TimedOut { "sC" } else { "SC" };
                server.unreachable(&e);
                at.meter.unreachable(server, attempt < cfg.retries);
                avoid.push(server.number());
            }
        }
    }
    None
}
