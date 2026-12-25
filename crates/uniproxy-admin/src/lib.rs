//! The admin endpoint: `/metrics` (Prometheus), `/stats.json`, `/stats.csv`, `/healthz`, the web
//! dashboard at `/ui`, and `POST /api` — the HAProxy runtime API (stats-socket commands,
//! `;`-separated, in the body). It shows the sites and the TCP listeners alike.
//!
//! Reads are unauthenticated (like HAProxy's stats socket on localhost): bind it to a loopback
//! or internal address. Commands that change state need `api.token` in the config and
//! `Authorization: Bearer <token>`; without them the API runs at level `user` (show only).
//! Runs on one thread; a snapshot sums every thread's counters, off the request hot path.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod api;
mod guard;
mod pages;
mod request;

use std::cell::Cell;
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use pages::Reply;
use uniproxy_acl::lists::Lists;
use uniproxy_buf::Buf;
use uniproxy_core::names::Resolver;
use uniproxy_core::newcomer::Newcomer;
use uniproxy_core::overview::{Mode, Overview};
use uniproxy_rt::{self as rt, AsyncStream, LocalAccept, TcpStream};
use uniproxy_stats::Snapshot;
use uniproxy_stick::StickTable;
use uniproxy_tls::ServedCerts;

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
    /// Where the endpoint listens, for `show cli sockets`.
    pub listen: String,
    pub started: Instant,
    /// `run.node`: the name of this node in `show info` and the statistics.
    pub node: String,
    /// `run.description`, shown next to the node.
    pub description: Option<String>,
    /// The rings of the log (`rings`), for `show events`.
    pub events: std::sync::Arc<dyn Events>,
    /// The `peers` sections as the runtime last published them; `None` without peers.
    pub peers: Option<uniproxy_api::peers::PeersShared>,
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
}

/// `show events` with no rings.
pub struct NoEvents;

impl Events for NoEvents {
    fn rings(&self) -> Vec<(String, String, u64)> {
        Vec::new()
    }
    fn lines(&self, _ring: &str) -> Option<Vec<Vec<u8>>> {
        None
    }
}

pub use guard::HostNames;
pub use uniproxy_api::events::MAX_EVENT_LINES;

/// The rows of `show servers state` for these listeners: also what the state file keeps.
pub fn server_states(proxies: &[Overview]) -> Vec<ServerState> {
    api::server_states(proxies)
}

/// The text of the state file for these listeners: what `show servers state` prints.
pub fn server_state_text(proxies: &[Overview]) -> String {
    uniproxy_api::render_servers_state(&server_states(proxies))
}

pub use uniproxy_api::{ServerState, state_file};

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

/// Clients served at once. Whoever keeps connections open here must not use up the descriptors
/// that the proxy needs.
const MAX_CLIENTS: usize = 256;

/// How long a client may take to receive its answer.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the commands of one request may run. A `wait` holds its place for its delay, a minute at
/// most, and a request may chain several.
const RUN_TIMEOUT: Duration = Duration::from_secs(120);

/// Serves `admin` until accepting fails. `handshake` turns each accepted TCP connection into the
/// stream that is read and answered: the identity, for TLS, or the connection itself. It runs in
/// the connection's own task, so a slow one holds up no other. `None` closes the connection.
pub async fn serve<S, F, Fut>(accept: impl Into<LocalAccept>, admin: Admin, handshake: F)
where
    S: AsyncStream + 'static,
    F: Fn(TcpStream) -> Fut + 'static,
    Fut: Future<Output = Option<S>> + 'static,
{
    let (accept, admin, clients) = (accept.into(), Rc::new(admin), Rc::new(Cell::new(0)));
    let handshake = Rc::new(handshake);
    while let Ok((tcp, _)) = accept.accept().await {
        if let Some(place) = Place::take(&clients) {
            let (admin, handshake) = (admin.clone(), handshake.clone());
            rt::spawn(async move {
                if let Some(s) = handshake(tcp).await {
                    answer(&s, &admin).await;
                }
                drop(place);
            });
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

/// One of the [`MAX_CLIENTS`] places.
struct Place(Rc<Cell<usize>>);

impl Place {
    fn take(clients: &Rc<Cell<usize>>) -> Option<Place> {
        let free = clients.get() < MAX_CLIENTS;
        free.then(|| {
            clients.set(clients.get() + 1);
            UNANSWERED.fetch_add(1, SeqCst);
            Place(clients.clone())
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
        UNANSWERED.fetch_sub(1, SeqCst);
    }
}

async fn answer<S: AsyncStream>(s: &S, admin: &Admin) {
    let reply = match request::read(s).await {
        Ok(request) => match (guard::refusal(&request, &admin.names), &request.what) {
            (Some(why), _) => Reply::forbidden(why),
            (None, request::What::Commands(line)) => {
                let level = pages::level(admin, &request);
                let text = rt::timeout(RUN_TIMEOUT, api::run(admin, line, level))
                    .await
                    .unwrap_or_else(|_| "the commands did not finish within 120s\n".to_owned());
                Reply::ok(pages::TEXT, text)
            }
            (None, _) => pages::reply(admin, &request),
        },
        Err(request::Unread::Gone) => return,
        Err(request::Unread::Bad(why)) => pages::bad_request(why),
    };
    let _ = rt::timeout(SEND_TIMEOUT, s.send_all(Buf::from_vec(reply.into_bytes()))).await;
}
