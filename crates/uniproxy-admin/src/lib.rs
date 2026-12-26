//! The admin endpoint: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`, `/healthz`, the web
//! dashboard at `/ui`, and `POST /api` — the HAProxy runtime API (stats-socket commands,
//! `;`-separated, in the body). It shows the sites and the TCP listeners alike.
//!
//! Reads are unauthenticated (like HAProxy's stats socket on localhost): bind it to a loopback
//! or internal address. Commands that change state need `api.token` in the config and
//! `Authorization: Bearer <token>`; without them the API runs at level `user` (show only).
//! The same commands are given on command sockets, in the language of HAProxy's stats socket ([`commands`]).
//! Runs on one thread; a snapshot sums every thread's counters, off the request hot path.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod api;
mod budget;
mod commands;
mod guard;
mod pages;
mod request;
mod stats_page;
mod waiting;

use std::cell::Cell;
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use budget::{Budget, SMALL_REPLY_EXEMPT};
use pages::Reply;
use request::Request;
use uniproxy_acl::lists::Lists;
use uniproxy_buf::Buf;
use uniproxy_core::names::Resolver;
use uniproxy_core::newcomer::Newcomer;
use uniproxy_core::overview::{Mode, Overview};
use uniproxy_rt::{self as rt, AsyncStream, LocalAccept, TcpStream};
use uniproxy_stats::Snapshot;
use uniproxy_stick::StickTable;
use uniproxy_tls::ServedCerts;
use waiting::Waiting;

/// Makes servers for `add server`, as the configuration would have them.
pub trait ServerMaker: Send {
    /// The keywords that it knows.
    fn keywords(&self) -> Vec<&'static str>;

    /// A server that joins `backend`, of a proxy of this mode. `words` are its address and the
    /// keywords after it.
    fn make(&self, mode: Mode, backend: &str, server: &str, words: &[String]) -> Result<Made, String>;
}

/// A GUID names one thing of the configuration, whatever that is.
pub fn guid_taken(guid: &str) -> String {
    format!("guid '{guid}' is already used")
}

/// A server that is ready to join its backend.
pub struct Made {
    pub newcomer: Newcomer,
    /// `track [<backend>/]<server>`.
    pub track: Option<(Option<String>, String)>,
    pub warnings: Vec<String>,
}

/// The routes with a `mirror`, and how many copies were sent, have failed and were dropped.
pub type Copies = Vec<(String, [u64; 3])>;

/// Adds something to a text.
pub type Saying = Box<dyn Fn(&mut String) + Send>;

/// What the endpoint shows and controls.
pub struct Admin {
    /// The sites and the TCP listeners.
    pub proxies: Vec<Overview>,
    /// Makes the servers of `add server`; `None`: there are none but those of the configuration.
    pub maker: Option<Box<dyn ServerMaker>>,
    /// Stick tables by name.
    pub tables: Arc<HashMap<String, Arc<StickTable>>>,
    /// When the clock of the tables' entries began.
    pub tables_epoch: Instant,
    /// Maps and the files of ACLs.
    pub lists: Arc<Lists>,
    /// The certificates the listener serves, changed by `set ssl cert` and friends.
    pub certs: Arc<ServedCerts>,
    /// The DNS servers behind the names of servers.
    pub resolvers: Vec<Resolver>,
    /// Lifts the runtime API to the admin level; `None`: it only shows.
    pub token: Option<String>,
    /// By which names it is called.
    pub names: HostNames,
    pub threads: usize,
    /// Limits shared by the frontends: `set maxconn global`, `set rate-limit connections`.
    pub global: Arc<uniproxy_core::gate::Global>,
    /// `Hard_maxconn` of `show info`: the connections the configuration allows at most.
    pub hard_maxconn: u32,
    /// `Ulimit-n` of `show info`: the soft limit on open files when the process started.
    pub open_files: Option<u64>,
    /// Where commands are taken, for `show cli sockets`.
    pub sockets: Vec<CliSocket>,
    pub started: Instant,
    /// `Release_date` of `show info`: see [`program_date`].
    pub released: String,
    /// `run.node`: the name of this node in `show info` and the statistics.
    pub node: String,
    /// `run.description`, shown next to the node.
    pub description: Option<String>,
    /// The rings of the log (`rings`), for `show events`.
    pub events: std::sync::Arc<dyn Events>,
    /// The `peers` sections as the runtime last published them; `None` without peers.
    pub peers: Option<uniproxy_api::peers::PeersShared>,
    /// The spans that the collector of `tracing` has taken, and those that were dropped; `None` without it.
    pub traces: Option<Box<dyn Fn() -> (u64, u64) + Send>>,
    /// How the copies of the routes with a `mirror` have ended; `None`: there is no such route.
    pub mirrors: Option<Box<dyn Fn() -> Copies + Send>>,
    /// The root certificate of `tls: internal` in PEM, once there is one; `None`: no site needs it.
    pub internal_ca: Option<Arc<std::sync::OnceLock<String>>>,
    /// What `/metrics` says of the UDP listeners beside their statistics; `None` without them.
    pub udp: Option<Saying>,
    /// Reads the state of the addresses that are shared with other machines (`vrrp`); `None` without them.
    pub vrrp: Option<Box<dyn Fn() -> uniproxy_api::vrrp::VrrpState + Send>>,
    /// The ACME certificates for `acme status`, `acme renew` and `acme challenge_ready`; `None`
    /// without ACME.
    pub acme: Option<Box<dyn uniproxy_api::AcmeControl + Send>>,
}

/// The rings of the log as `show events` reads them. The process implements it over its rings.
pub trait Events: Send + Sync {
    /// Name, description and dropped lines of each ring, by name.
    fn rings(&self) -> Vec<(String, String, u64)>;
    /// The newest lines of a ring, at most [`MAX_EVENT_LINES`], oldest first. `None`: no such ring.
    fn lines(&self, ring: &str) -> Option<Vec<Vec<u8>>>;
    /// Reads a ring from its oldest line on, or with `is_new` only what is written from now on. `None`: no such
    /// ring.
    fn follow(&self, ring: &str, is_new: bool) -> Option<Follower>;
}

/// Gives the next lines each time, some at once and not all; none: there are no new ones yet.
pub type Follower = Box<dyn FnMut() -> Vec<Vec<u8>>>;

/// `show events` with no rings.
pub struct NoEvents;

impl Events for NoEvents {
    fn rings(&self) -> Vec<(String, String, u64)> {
        Vec::new()
    }
    fn lines(&self, _ring: &str) -> Option<Vec<Vec<u8>>> {
        None
    }
    fn follow(&self, _ring: &str, _is_new: bool) -> Option<Follower> {
        None
    }
}

pub use guard::HostNames;
pub use stats_page::StatsKeeper;
pub use uniproxy_api::events::MAX_EVENT_LINES;

/// `api.max_payload`: the most bytes that the commands of one request may have.
pub fn set_max_payload(bytes: usize) {
    request::limit_body(bytes);
}

/// The day of the program's file, `2026/12/26`: that of its build, or of its installation. Empty if it cannot be
/// read, as within a chroot.
pub fn program_date() -> String {
    let changed = std::env::current_exe().and_then(|p| p.metadata()).and_then(|m| m.modified()).ok();
    let secs = changed.and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
    secs.map_or_else(String::new, |s| {
        let day = uniproxy_time::Civil::at(s as i64);
        format!("{}/{:02}/{:02}", day.year, day.month, day.day)
    })
}

/// `run.anon_key`: the key of `set anon on` when a session gives none.
pub fn set_anon_key(key: u32) {
    api::set_global_anon_key(key);
}

/// The rows of `show servers state` for these listeners: also what the state file keeps.
pub fn server_states(proxies: &[Overview]) -> Vec<ServerState> {
    api::server_states(proxies)
}

/// The text of the state file for these listeners: what `show servers state` prints.
pub fn server_state_text(proxies: &[Overview]) -> String {
    uniproxy_api::render_servers_state(&server_states(proxies))
}

pub use commands::{CommandSocket, HELLO, SocketRules};
pub use uniproxy_api::{CliSocket, Level, ServerState, Severity, state_file};

impl Admin {
    /// The statistics of everything as one.
    fn snapshot(&self) -> Snapshot {
        let mut all = Snapshot::default();
        for p in &self.proxies {
            all.append(p.snapshot());
        }
        all
    }
}

/// Requests answered at once. Whoever keeps connections open here must not use up the descriptors
/// that the proxy needs. (Those that have not sent their request are counted in [`waiting`].)
const MAX_CLIENTS: usize = 256;

/// How long a client may take to receive its answer.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the commands of one request may run. A `wait` holds its place for its delay, a minute at
/// most, and a request may chain several.
const RUN_TIMEOUT: Duration = Duration::from_secs(120);

/// What the HTTP endpoint and the command sockets share: what they show and control, and the memory for their
/// answers.
#[derive(Clone)]
pub struct Endpoint {
    admin: Rc<Admin>,
    budget: Budget,
}

impl Endpoint {
    pub fn new(admin: Admin) -> Endpoint {
        Endpoint { admin: Rc::new(admin), budget: Budget::default() }
    }

    /// Serves these command sockets on this thread until the process is told to stop, and the connections that the
    /// master sends on `line`. `silence`: how long a connection may say nothing, or not read its answer.
    pub fn take_commands(&self, sockets: Vec<CommandSocket>, line: Option<uniproxy_io::ferry::Ferry>, silence: Duration) {
        commands::serve(self.clone(), sockets, line, silence);
    }

    /// Serves HTTP until the process is told to stop: a worker that a reload has replaced has the same socket as
    /// the new one, and a command that it took would change nothing for new clients. `handshake` turns each accepted
    /// TCP connection into the stream that is read and answered: the identity, for TLS, or the connection itself. It
    /// runs in the connection's own task, so a slow one holds up no other. `None` closes the connection.
    pub async fn serve<S, F, Fut>(&self, accept: impl Into<LocalAccept>, handshake: F)
    where
        S: AsyncStream + 'static,
        F: Fn(TcpStream) -> Fut + 'static,
        Fut: Future<Output = Option<S>> + 'static,
    {
        serve_at_most(waiting::MAX_WAITING, accept.into(), self.clone(), handshake).await;
    }
}

/// [`Endpoint::serve`] for an endpoint that has nothing else.
pub async fn serve<S, F, Fut>(accept: impl Into<LocalAccept>, admin: Admin, handshake: F)
where
    S: AsyncStream + 'static,
    F: Fn(TcpStream) -> Fut + 'static,
    Fut: Future<Output = Option<S>> + 'static,
{
    Endpoint::new(admin).serve(accept, handshake).await;
}

/// [`serve`], with room for `waiting` connections that have not sent their request.
async fn serve_at_most<S, F, Fut>(waiting: usize, accept: LocalAccept, endpoint: Endpoint, handshake: F)
where
    S: AsyncStream + 'static,
    F: Fn(TcpStream) -> Fut + 'static,
    Fut: Future<Output = Option<S>> + 'static,
{
    let (clients, waiting) = (Rc::new(Cell::new(0)), Waiting::new(waiting));
    let Endpoint { admin, budget } = endpoint;
    let handshake = Rc::new(handshake);
    while let Some((tcp, peer)) = accept.accept_until_shutdown().await {
        let (place, is_full) = waiting.enter(peer.ip());
        let (admin, asked, clients, budget, handshake) = (admin.clone(), admin.clone(), clients.clone(), budget.clone(), handshake.clone());
        let unanswered = Unanswered::new();
        rt::spawn(async move {
            let request = async {
                let s = handshake(tcp).await?;
                let request = request::read(&s, |r| pages::level(&asked, r) >= Level::Admin).await;
                Some((s, request))
            };
            let read = place.hold(request).await;
            drop(place);
            if let Some(Some((s, request))) = read {
                match Place::take(&clients, MAX_CLIENTS) {
                    Some(_place) => answer(&s, request, &admin, &budget).await,
                    None => send_reply(&s, Reply::busy("too many requests at once\n").into_bytes()).await,
                }
            }
            drop(unanswered);
        });
        if is_full {
            // The one that had to go closes its connection before the next one is taken.
            rt::yield_now().await;
        }
    }
}

/// Clients of this process that have no answer yet.
static UNANSWERED: AtomicUsize = AtomicUsize::new(0);

/// Before the process ends: waits for the answers that are on their way, but not for long.
pub fn finish() {
    let began = Instant::now();
    while UNANSWERED.load(SeqCst) > 0 && began.elapsed() < Duration::from_millis(1500) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Unanswered;

impl Unanswered {
    fn new() -> Unanswered {
        UNANSWERED.fetch_add(1, SeqCst);
        Unanswered
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        UNANSWERED.fetch_sub(1, SeqCst);
    }
}

/// One of a number of places, until it is dropped.
struct Place(Rc<Cell<usize>>);

impl Place {
    fn take(clients: &Rc<Cell<usize>>, most: usize) -> Option<Place> {
        let free = clients.get() < most;
        free.then(|| {
            clients.set(clients.get() + 1);
            Place(clients.clone())
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

async fn answer<S: AsyncStream>(s: &S, request: Result<Request, request::Unread>, admin: &Admin, budget: &Budget) {
    let request = match request {
        Ok(request) => request,
        Err(request::Unread::Gone) => return,
        Err(request::Unread::Bad(why)) => {
            send_reply(s, pages::bad_request(why).into_bytes()).await;
            return;
        }
    };
    if let Some(why) = guard::refusal(&request, &admin.names) {
        send_reply(s, Reply::forbidden(why).into_bytes()).await;
        return;
    }
    if matches!(&request.what, request::What::Get(p) if p == b"/healthz") {
        send_reply(s, pages::reply(admin, &request).into_bytes()).await;
        return;
    }
    let level = pages::level(admin, &request);
    let _unauth = if level < Level::Admin {
        match budget.take_unauth_slot() {
            Some(slot) => Some(slot),
            None => {
                send_reply(s, Reply::busy("too many concurrent unauthenticated admin requests\n").into_bytes()).await;
                return;
            }
        }
    } else {
        None
    };
    let mut bytes = budget.reserve(level);
    let wire = match &request.what {
        request::What::Commands(line) => {
            if bytes.available() == 0 {
                Reply::busy("admin reply memory budget is full\n").into_bytes()
            } else {
                let text = match rt::timeout(RUN_TIMEOUT, api::run(admin, line, level, &mut bytes)).await {
                    Ok(text) => text,
                    Err(_) => {
                        bytes.release();
                        "the commands did not finish within 120s\n".to_owned()
                    }
                };
                Reply::ok(pages::TEXT, text).into_bytes()
            }
        }
        _ => {
            if pages::is_snapshot_page(&request.what) && bytes.available() == 0 {
                Reply::busy("admin reply memory budget is full\n").into_bytes()
            } else {
                let wire = pages::reply(admin, &request).into_bytes();
                if wire.len() > SMALL_REPLY_EXEMPT && !bytes.set_exact(wire.len()) {
                    drop(wire);
                    Reply::busy("admin reply memory budget is full\n").into_bytes()
                } else {
                    wire
                }
            }
        }
    };
    send_reply(s, wire).await;
    drop(bytes);
}

async fn send_reply<S: AsyncStream>(s: &S, wire: Vec<u8>) {
    let _ = rt::timeout(SEND_TIMEOUT, s.send_all(Buf::from_vec(wire))).await;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    pub(crate) fn test_admin(token: Option<&str>) -> Admin {
        Admin {
            proxies: Vec::new(),
            maker: None,
            tables: Arc::new(HashMap::new()),
            tables_epoch: Instant::now(),
            lists: Arc::new(Lists::default()),
            certs: Arc::new(ServedCerts::default()),
            resolvers: Vec::new(),
            token: token.map(str::to_owned),
            names: HostNames::default(),
            threads: 1,
            global: uniproxy_core::gate::Global::new(1024),
            hard_maxconn: 1024,
            open_files: None,
            sockets: Vec::new(),
            started: Instant::now(),
            released: String::new(),
            node: "test".into(),
            description: None,
            events: Arc::new(NoEvents),
            peers: None,
            traces: None,
            mirrors: None,
            internal_ca: None,
            udp: None,
            vrrp: None,
            acme: None,
        }
    }

    async fn read_and_answer(s: &MockStream, admin: &Admin, budget: &Budget) {
        let request = request::read(s, |r| pages::level(admin, r) >= Level::Admin).await;
        answer(s, request, admin, budget).await;
    }

    struct MockStream {
        rx: RefCell<Vec<u8>>,
        pos: Cell<usize>,
        tx: Rc<RefCell<Vec<u8>>>,
        hold_send: Option<Rc<Cell<bool>>>,
    }

    impl MockStream {
        fn new(req: &str, hold_send: Option<Rc<Cell<bool>>>) -> (Self, Rc<RefCell<Vec<u8>>>) {
            let tx = Rc::new(RefCell::new(Vec::new()));
            let stream = Self {
                rx: RefCell::new(req.as_bytes().to_vec()),
                pos: Cell::new(0),
                tx: tx.clone(),
                hold_send,
            };
            (stream, tx)
        }
    }

    impl AsyncStream for MockStream {
        async fn recv(&self, mut buf: Buf) -> (std::io::Result<usize>, Buf) {
            let rx = self.rx.borrow();
            let pos = self.pos.get();
            if pos >= rx.len() {
                return (Ok(0), buf);
            }
            let spare = buf.spare_mut();
            let n = (rx.len() - pos).min(spare.len());
            spare[..n].copy_from_slice(&rx[pos..pos + n]);
            buf.commit(n);
            self.pos.set(pos + n);
            (Ok(n), buf)
        }

        async fn send_all(&self, buf: Buf) -> (std::io::Result<()>, Buf) {
            if buf.as_slice().len() > 1024
                && let Some(hold) = &self.hold_send
            {
                while hold.get() {
                    rt::yield_now().await;
                }
            }
            self.tx.borrow_mut().extend_from_slice(buf.as_slice());
            (Ok(()), buf)
        }

        async fn shutdown_write(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn unauth_slow_reader_flood_is_bounded_while_healthz_and_admin_succeed() {
        rt::block_on(async {
            let admin = Rc::new(test_admin(Some("secret-token")));
            let budget = Budget::default();
            let hold = Rc::new(Cell::new(true));
            let body = "show info;".repeat(64);
            let post = format!(
                "POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );

            // Spawn 64 unauthenticated slow readers at once.
            let finished = Rc::new(Cell::new(0usize));
            let mut outputs = Vec::new();
            for _ in 0..64 {
                let (stream, tx) = MockStream::new(&post, Some(hold.clone()));
                outputs.push(tx);
                let (admin, budget, finished) = (admin.clone(), budget.clone(), finished.clone());
                rt::spawn(async move {
                    read_and_answer(&stream, &admin, &budget).await;
                    finished.set(finished.get() + 1);
                });
            }

            // Let all 64 tasks read their request; excess 48 must fail fast with 503 while 16
            // remain active and stalled inside `send_all`.
            for _ in 0..200 {
                rt::yield_now().await;
                if finished.get() == 64 - budget::MAX_UNAUTH_ACTIVE
                    && budget.unauth_active() == budget::MAX_UNAUTH_ACTIVE
                    && budget.unauth_bytes() > 0
                {
                    break;
                }
            }
            assert_eq!(budget.unauth_active(), budget::MAX_UNAUTH_ACTIVE);
            assert!(budget.unauth_bytes() > 0 && budget.unauth_bytes() <= budget::MAX_UNAUTH_BYTES);
            assert_eq!(finished.get(), 64 - budget::MAX_UNAUTH_ACTIVE);
            let rejected = outputs
                .iter()
                .filter(|tx| tx.borrow().starts_with(b"HTTP/1.1 503 "))
                .count();
            assert_eq!(rejected, 64 - budget::MAX_UNAUTH_ACTIVE);

            // `/healthz` still succeeds immediately during an unauthenticated flood.
            let (health_s, health_tx) = MockStream::new(
                "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                None,
            );
            read_and_answer(&health_s, &admin, &budget).await;
            assert!(health_tx.borrow().starts_with(b"HTTP/1.1 200 "));

            // An authenticated operator bypasses the unauthenticated cap and gets 200 immediately.
            let (adm_s, adm_tx) = MockStream::new(
                "POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret-token\r\nContent-Length: 9\r\n\r\nshow info",
                None,
            );
            read_and_answer(&adm_s, &admin, &budget).await;
            let adm_text = String::from_utf8_lossy(&adm_tx.borrow()).into_owned();
            assert!(adm_text.starts_with("HTTP/1.1 200 "), "{adm_text}");
            assert!(adm_text.contains("Name: UniProxy"), "{adm_text}");

            // Unblock the 16 slow readers and confirm every slot and byte is returned.
            hold.set(false);
            for _ in 0..200 {
                rt::yield_now().await;
                if finished.get() == 64 {
                    break;
                }
            }
            assert_eq!(finished.get(), 64);
            let ok = outputs
                .iter()
                .filter(|tx| tx.borrow().starts_with(b"HTTP/1.1 200 "))
                .count();
            assert_eq!(ok, budget::MAX_UNAUTH_ACTIVE);
            assert_eq!(budget.unauth_active(), 0);
            assert_eq!(budget.unauth_bytes(), 0);
            assert_eq!(budget.total_bytes(), 0);
        });
    }

    /// The endpoint on a port of its own, with room for `waiting` connections without a request.
    fn endpoint(waiting: usize) -> std::net::SocketAddr {
        let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        rt::spawn(serve_at_most(waiting, listener.into(), Endpoint::new(test_admin(Some("secret-token"))), |tcp| async move { Some(tcp) }));
        addr
    }

    /// Runs what blocks on a thread of its own while the endpoint serves.
    async fn beside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let thread = std::thread::spawn(work);
        while !thread.is_finished() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        thread.join().unwrap()
    }

    fn connect(addr: std::net::SocketAddr) -> std::net::TcpStream {
        let s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    fn ask(mut s: std::net::TcpStream, text: &str) -> String {
        use std::io::{Read, Write};
        s.write_all(text.as_bytes()).unwrap();
        let mut got = String::new();
        s.read_to_string(&mut got).unwrap();
        got
    }

    const HEALTH: &str = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    const INFO: &str = "POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret-token\r\nContent-Length: 14\r\n\r\nshow cli level";

    #[test]
    fn connections_that_say_nothing_do_not_keep_others_from_an_answer() {
        use std::io::{Read, Write};
        rt::block_on(async {
            let addr = endpoint(4);
            beside(move || {
                let mut silent: Vec<_> = (0..4).map(|_| connect(addr)).collect();
                // Some have begun their request, and do not go on.
                silent[1].write_all(b"GET /healthz HT").unwrap();
                silent[2].write_all(&INFO.as_bytes()[..INFO.len() - 5]).unwrap();
                for _ in 0..3 {
                    assert!(ask(connect(addr), HEALTH).starts_with("HTTP/1.1 200 "));
                    assert!(ask(connect(addr), INFO).ends_with("\r\n\r\nadmin\n"));
                    silent.push(connect(addr));
                }
                // Those that have waited longest had to go; the last ones are still there.
                assert_eq!(silent[0].read(&mut [0; 16]).unwrap(), 0);
                assert!(ask(silent.pop().unwrap(), HEALTH).starts_with("HTTP/1.1 200 "));
            })
            .await;
        });
    }

    #[test]
    fn long_commands_are_read_for_the_operator_only() {
        rt::block_on(async {
            let addr = endpoint(4);
            request::limit_body(1 << 20);
            beside(move || {
                let long = |token: &str| format!("POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Length: 100000\r\n\r\n");
                // The answer comes before any of the body is there.
                let refused = ask(connect(addr), &long("guess"));
                assert!(refused.starts_with("HTTP/1.1 400 ") && refused.contains("need the token"), "{refused}");
                let text = long("secret-token") + "show cli level" + &"\n".repeat(100_000 - 14);
                assert!(ask(connect(addr), &text).ends_with("\r\n\r\nadmin\n"));
            })
            .await;
        });
    }

    #[test]
    fn who_asks_all_the_time_and_all_at_once_is_answered_each_time() {
        rt::block_on(async {
            // There is room for exactly as many as there are.
            let addr = endpoint(32);
            beside(move || {
                // Many jobs that begin at the same moment, each with several requests.
                let jobs: Vec<_> = (0..32)
                    .map(|n| {
                        std::thread::spawn(move || {
                            for _ in 0..20 {
                                let text = if n % 2 == 0 { HEALTH } else { INFO };
                                assert!(ask(connect(addr), text).starts_with("HTTP/1.1 200 "));
                            }
                        })
                    })
                    .collect();
                jobs.into_iter().for_each(|job| job.join().unwrap());
            })
            .await;
        });
    }

    #[test]
    fn honest_concurrent_unauthenticated_monitoring_requests_all_succeed() {
        rt::block_on(async {
            let admin = Rc::new(test_admin(None));
            let budget = Budget::default();
            let paths = [
                "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "GET /stats.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "GET /stats.csv HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\n\r\nshow info",
            ];
            let done = Rc::new(Cell::new(0usize));
            let mut outputs = Vec::new();
            for i in 0..budget::MAX_UNAUTH_ACTIVE {
                let (stream, tx) = MockStream::new(paths[i % paths.len()], None);
                outputs.push(tx);
                let (admin, budget, done) = (admin.clone(), budget.clone(), done.clone());
                rt::spawn(async move {
                    read_and_answer(&stream, &admin, &budget).await;
                    done.set(done.get() + 1);
                });
            }
            for _ in 0..200 {
                rt::yield_now().await;
                if done.get() == budget::MAX_UNAUTH_ACTIVE {
                    break;
                }
            }
            assert_eq!(done.get(), budget::MAX_UNAUTH_ACTIVE);
            for tx in &outputs {
                assert!(tx.borrow().starts_with(b"HTTP/1.1 200 "));
            }
            assert_eq!(budget.total_bytes(), 0);
            assert_eq!(budget.unauth_active(), 0);
        });
    }
}

/// Internal request parser exposed for fuzz targets.
#[doc(hidden)]
pub mod fuzz {
    use crate::{HostNames, guard, request};

    pub enum Parsed {
        Partial,
        Bad,
        Complete {
            head_len: usize,
            body_len: Option<usize>,
            get_path: Option<Vec<u8>>,
            is_commands: bool,
        },
    }

    pub fn parse_request(data: &[u8]) -> Parsed {
        match request::parse(data) {
            Ok(None) => Parsed::Partial,
            Err(_) => Parsed::Bad,
            Ok(Some((req, head_len, body_len))) => {
                let _ = guard::refusal(&req, &HostNames::default());
                let (get_path, is_commands) = match req.what {
                    request::What::Get(path) => (Some(path), false),
                    request::What::Commands(_) => (None, true),
                    request::What::Other => (None, false),
                };
                Parsed::Complete { head_len, body_len, get_path, is_commands }
            }
        }
    }
}
