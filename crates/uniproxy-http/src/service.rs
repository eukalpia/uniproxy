//! Configuration of the HTTP proxy: routes compiled to server pools, shared by threads.

use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::conn_error::ConnError;
use uniproxy_config::Config;
use uniproxy_config::model::{Action, Address, CloseSpread, RateKey, Site};
use uniproxy_core::greeting::Ends;
use uniproxy_core::health::Checks;
use uniproxy_core::lb::{Addrs, Algo, Picker, Pool};
use uniproxy_core::newcomer::{Newcomer, Wanted};
use uniproxy_core::overview::{self, Overview};
use uniproxy_core::pipe::Patience;
use uniproxy_h1::Limits;
use uniproxy_route::Router;

use uniproxy_stick::{RateLimiter, StickKey};

use crate::frontend::{FrontId, Frontend};
use crate::pool::IdlePool;
use crate::stats_page::{Office, StatsRoute};

mod build;
mod caches;

pub(crate) use caches::SiteCaches;

/// Global HTTP timeouts and limits.
#[derive(Debug, Clone)]
pub struct HttpOptions {
    /// Time to receive a complete request head (HAProxy `timeout http-request`).
    pub head_timeout: Duration,
    /// For the TLS handshake of a client.
    pub handshake_timeout: Duration,
    /// Idle time allowed between requests on a kept-alive client connection
    /// (HAProxy `timeout http-keep-alive`).
    pub keepalive_timeout: Duration,
    /// When the connections of clients end at a graceful stop (`run.close_spread`).
    pub close_spread: CloseSpread,
    /// Longest time a client may take to accept what we send outside a route's exchange (where
    /// the route's `timeouts.idle` counts): the proxy's own replies, HTTP/2 output.
    pub write_timeout: Duration,
    /// Largest request head.
    pub max_head: usize,
    /// Largest response head from a server.
    pub max_response_head: usize,
    /// Idle connections kept per server per thread. Generous on purpose: when it is below
    /// the real concurrency, every extra request opens and closes a server connection
    /// (measured: HTTP/2 with 1280 concurrent streams fell from 350k to 8k req/s at 64).
    /// Idle ones still expire after 30 s.
    pub max_idle_per_server: usize,
    /// Whether this listener terminates TLS (sets `X-Forwarded-Proto`).
    pub tls: bool,
    /// Event-loop threads (sizes the rate-limit tables).
    pub threads: usize,
    /// Files from the disk that all threads together may hold open.
    pub open_files: usize,
    /// Directory of the config file: relative `-f` pattern files and `file` replies resolve
    /// against it.
    pub config_dir: Option<std::path::PathBuf>,
    /// The process takes the place of one that has crashed: what is not needed to serve does not keep it
    /// from serving.
    pub after_crash: bool,
    /// Maps and the files of ACLs, which TCP listeners share.
    pub lists: Arc<uniproxy_acl::lists::Lists>,
    /// The bandwidth limits, which TCP listeners share. `None`: those of the configuration.
    pub bandwidth: Option<Arc<uniproxy_pace::Limits>>,
    /// Responses compressed at once in the process (`limits.max_compressions`).
    pub max_compressions: u32,
    /// How busy a thread may be, in percent, to begin to compress (`limits.max_compression_cpu`).
    pub max_compression_cpu: u8,
    /// HTTP/2 settings of our side of a client connection (`limits.http2`).
    pub h2: uniproxy_h2conn::Settings,
    /// HTTP/2 settings of our side of a server connection (`limits.http2_upstream`).
    pub h2_client: uniproxy_h2conn::Settings,
    /// `false`: no HTTP/2 to clients, neither in ALPN nor with prior knowledge.
    pub h2_enabled: bool,
    /// `tune.h2.log-errors`
    pub h2_log_errors: uniproxy_config::model::H2Errors,
    /// `tune.glitches.kill.cpu-usage`: a connection with too many glitches ends only when its thread is as
    /// busy as that, in percent. 0: always.
    pub glitches_cpu: u8,
    /// `limits.streams_elasticity`, in percent. 0: off.
    pub streams_elasticity: u32,
    /// GET, HEAD and DELETE of HTTP/1.0 may have a body (`limits.http10_payload`).
    pub http10_payload: bool,
    /// HTTP/3 of our side of a client connection (`limits.http3`).
    pub h3: crate::h3::settings::Http3,
    /// The `mailers` sections: the alerts of the routes are queued here. `None`: no section.
    pub mail: Option<Arc<uniproxy_core::mail::Mail>>,
    /// The stick tables of the process and the instant they count from, when the caller built them
    /// (the tables are shared with TCP listeners and `peers`). `None`: they are built here.
    pub stick: Option<uniproxy_core::stick::Shared>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            stick: None,
            head_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(60),
            close_spread: CloseSpread::AtOnce,
            write_timeout: Duration::from_secs(60),
            max_head: 16 * 1024,
            max_response_head: 64 * 1024,
            max_idle_per_server: 4096,
            tls: false,
            threads: 1,
            open_files: 1024,
            config_dir: None,
            after_crash: false,
            lists: Arc::default(),
            bandwidth: None,
            max_compressions: 256,
            max_compression_cpu: 100,
            h2: uniproxy_h2conn::Settings::default(),
            h2_client: uniproxy_h2conn::Settings::client(),
            h2_enabled: true,
            h2_log_errors: Default::default(),
            glitches_cpu: 0,
            streams_elasticity: 0,
            http10_payload: false,
            h3: Default::default(),
            mail: None,
        }
    }
}

/// What a route does with its requests.
pub(crate) enum RouteRt {
    Proxy(Box<ProxyRoute>),
    Redirect { to: String, code: u16 },
    /// Another route takes the request.
    Use(UseRoute),
    /// The statistics page.
    Stats(Box<StatsRoute>),
}

pub(crate) enum UseRoute {
    /// The one with this index.
    Known(usize),
    /// The one with the name that comes out of this, if it may be named by a request.
    Named(Box<uniproxy_rules::LogFmt>),
}

impl RouteRt {
    pub(crate) fn proxy(&self) -> Option<&ProxyRoute> {
        match self {
            RouteRt::Proxy(p) => Some(p),
            RouteRt::Redirect { .. } | RouteRt::Use(_) | RouteRt::Stats(_) => None,
        }
    }
}

/// A route to servers: its pool and how requests are sent there.
pub(crate) struct ProxyRoute {
    pub(crate) pool: Arc<Pool>,
    /// HAProxy `id` of the route's proxy, and its `guid`.
    pub(crate) number: u32,
    pub(crate) guid: Option<Box<str>>,
    pub(crate) connect: Duration,
    pub(crate) request: Duration,
    pub(crate) idle: Duration,
    /// The longest silence of the client.
    pub(crate) client: Duration,
    /// Silence allowed after a protocol switch (WebSocket).
    pub(crate) tunnel: Patience,
    /// How long a request waits for a free server when all are at `max_connections`.
    pub(crate) queue: Duration,
    /// The site's compression policy, when it compresses.
    pub(crate) compress: Option<Arc<uniproxy_compress::Policy>>,
    /// The bodies that are opened, when the site opens any.
    pub(crate) openings: Option<Arc<crate::exchange::Openings>>,
    /// The texts that are replaced in its answers.
    pub(crate) replace: Option<Arc<crate::replace::Replace>>,
    /// The pages in its answers that include others.
    pub(crate) ssi: Option<Arc<crate::ssi::Ssi>>,
    /// What `balance: uri` / `header:<name>` hashes.
    pub(crate) hash_by: Option<HashKey>,
    pub(crate) checks: Checks,
    /// Connect retries to other servers after a refused connection (HAProxy `retries`).
    pub(crate) retries: u32,
    /// Cookie persistence (HAProxy `cookie`), when the route has it.
    pub(crate) cookie: Option<Arc<crate::persist::CookieRt>>,
    /// Which failures are retried (HAProxy `retry-on`).
    pub(crate) retry_on: uniproxy_config::model::RetryOn,
    /// `option redispatch`: `None` pins a cookie to its server; `Some` lets a retry leave it.
    pub(crate) redispatch: Option<i32>,
    /// `option persist`: a cookie's server gets the request even when it is down.
    pub(crate) persist: bool,
    /// `abort_on_close`: a request ends when its HTTP/1 client leaves (`option abortonclose`).
    pub(crate) abort_on_close: bool,
    /// `prefer_last_server`: a client connection goes back to the server it used last.
    pub(crate) prefer_last_server: bool,
    /// `pool_max_conn`: idle connections kept per server (`None`: this thread's default).
    pub(crate) pool_max_conn: Option<u32>,
    /// `option checkcache`: a response that sets a cookie and could be cached is not sent.
    pub(crate) checkcache: bool,
    /// `max_keep_alive_queue`: how many requests may queue for the server of the last request of
    /// a client connection (`None`: no limit).
    pub(crate) max_keep_alive_queue: Option<u32>,
    /// `pool_purge_delay`: how long an idle connection may wait (`None`: the default).
    pub(crate) pool_purge_delay: Option<Duration>,
    /// `mirror`: who gets copies of the requests.
    pub(crate) mirror: Option<Arc<crate::mirror::Mirror>>,
    /// Some route sends its copies here, with a field that says so.
    pub(crate) takes_copies: bool,
    /// `files`: looked for before a server is asked.
    pub(crate) files: Option<Arc<crate::files::Files>>,
    /// Whether requests are routed here. Read on every request that matches the route; set by
    /// `publish backend` and `unpublish backend`.
    pub(crate) published: Arc<std::sync::atomic::AtomicBool>,
}

/// A route's compiled `use_server`, `force_persist`, `ignore_persist` and `force_be_switch` rules.
/// `None` as a condition means unconditional.
#[derive(Default)]
pub(crate) struct RoutePins {
    /// In config order.
    pub(crate) use_server: Vec<(uniproxy_core::tcp_pins::Used, Option<uniproxy_acl::cond::Condition>)>,
    pub(crate) force_persist: Vec<uniproxy_acl::cond::Condition>,
    pub(crate) ignore_persist: Vec<uniproxy_acl::cond::Condition>,
    /// While one holds, an unpublished route takes requests.
    pub(crate) force_be_switch: Vec<uniproxy_acl::cond::Condition>,
}

impl RoutePins {
    /// Whether nothing here speaks about the server of a request.
    pub(crate) fn say_nothing(&self) -> bool {
        self.use_server.is_empty() && self.force_persist.is_empty() && self.ignore_persist.is_empty()
    }
}

/// Everything immutable the HTTP proxy needs; built once per config, shared by threads.
/// Compiled ACLs and rule lists of one site.
pub(crate) struct SiteRules {
    pub acls: uniproxy_acl::cond::AclSet,
    pub req: uniproxy_rules::RuleSet,
    /// Implicit SPOE `on-switching-rules` event rules, evaluated after `req` and before routing.
    /// Empty when unused.
    pub switching: uniproxy_rules::RuleSet,
    /// What the engines of the site are asked when the route is known, before the rules of the route; when
    /// there is a connection to a server; and before the rules on a response. Mostly empty.
    pub backend: uniproxy_rules::RuleSet,
    pub on_server: uniproxy_rules::RuleSet,
    pub on_response: uniproxy_rules::RuleSet,
    pub resp: uniproxy_rules::RuleSet,
    /// `http-after-response`: after `resp`, on every response (the proxy's own too).
    pub after: uniproxy_rules::RuleSet,
    /// The lengths of the capture slots of the requests and of the responses, by their numbers:
    /// those of `captures`, then those that the rules of the site and of its routes add.
    pub slots: [Vec<usize>; 2],
}

/// How a hash balance makes its key from a request.
pub(crate) struct HashKey {
    pub part: HashPart,
    pub function: uniproxy_core::hashing::HashFunc,
    pub avalanche: bool,
}

/// The request part a hash balance uses.
pub(crate) enum HashPart {
    /// The path (`balance uri`, with its `len`, `depth`, `whole`, `path-only` options).
    Uri(uniproxy_config::model::UriOpts),
    /// The first value of this header, lowercase name (HAProxy `balance hdr(<name>)`).
    Header(String),
    /// The domain of the header's value (`hdr(<name>) use_domain_only`).
    HeaderDomain(String),
    /// The value of a query parameter (`url_param:<name>`).
    UrlParam(String),
}

impl HashKey {
    /// The key of `balance` with the options `hash`; `None` for one that needs none.
    pub(crate) fn of(balance: &uniproxy_config::model::Balance, hash: &uniproxy_config::model::HashConfig) -> Option<HashKey> {
        use uniproxy_config::model::{Balance, HashFunction};
        use uniproxy_core::hashing::HashFunc;
        let part = match balance {
            Balance::Uri(o) => HashPart::Uri(o.clone()),
            Balance::Header(h) => HashPart::Header(h.to_ascii_lowercase()),
            Balance::HeaderDomain(h) => HashPart::HeaderDomain(h.to_ascii_lowercase()),
            Balance::UrlParam(p) => HashPart::UrlParam(p.clone()),
            _ => return None,
        };
        let function = match hash.function {
            HashFunction::Sdbm => HashFunc::Sdbm,
            HashFunction::Djb2 => HashFunc::Djb2,
            HashFunction::Wt6 => HashFunc::Wt6,
            HashFunction::Crc32 => HashFunc::Crc32,
            HashFunction::None => HashFunc::None,
        };
        Some(HashKey { part, function, avalanche: hash.avalanche })
    }

    /// The key for a request; `None` (header or parameter absent) falls back to round-robin.
    /// Deterministic (not keyed): every proxy of a cluster sends a URI to the same server.
    pub(crate) fn key(&self, target: &[u8], headers: &[uniproxy_h1::Header<'_>]) -> Option<u64> {
        use uniproxy_core::hashing::{gen_hash, hdr_key, uri_key, url_param_key};
        let header = |name: &str| headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.value);
        let bytes: &[u8] = match &self.part {
            HashPart::Uri(o) => uri_key(target, o.whole, o.len, o.depth, o.path_only),
            HashPart::Header(name) => header(name)?,
            HashPart::HeaderDomain(name) => hdr_key(header(name)?, true)?,
            HashPart::UrlParam(name) => url_param_key(query_of(target), name.as_bytes())?,
        };
        Some(u64::from(gen_hash(self.function, self.avalanche, bytes)))
    }
}

/// The query string of a request target (after the first `?`), empty when there is none.
fn query_of(target: &[u8]) -> &[u8] {
    target.iter().position(|&b| b == b'?').map_or(&b""[..], |i| &target[i + 1..])
}

pub(crate) struct SiteLimit {
    pub limiter: RateLimiter<StickKey>,
    pub key: RateKey,
}

pub struct HttpService {
    pub(crate) stats: Arc<uniproxy_stats::Registry>,
    /// The routes to servers, for the statistics and the runtime API.
    pub(crate) backends: Vec<overview::Backend>,
    /// The addresses that are counted by themselves (`socket_stats`).
    pub(crate) sockets: Vec<Arc<uniproxy_core::sockets::Socket>>,
    /// The servers that take the state of one of a TCP listener (`track`).
    pub(crate) tracks: Vec<build::Outside>,
    /// The counters of each route (by `RouteId::index`); redirects have some too.
    pub(crate) backend_ids: Vec<uniproxy_stats::BackendId>,
    pub(crate) router: Router,
    pub(crate) routes: Vec<RouteRt>,
    /// By [`FrontId`].
    pub(crate) frontends: Vec<Frontend>,
    pub(crate) opts: HttpOptions,
    pub(crate) limits: Limits,
    /// Per site (by `SiteId::index`).
    pub(crate) rate_limits: Vec<Option<SiteLimit>>,
    /// The layout of the lines of each site, and of the global ones.
    pub(crate) log: crate::log_line::LogLayouts,
    /// `log_profiles`: the lines of `do-log profile <name>`.
    pub(crate) log_profiles: crate::log_line::Profiles,
    /// Some line asks of the connection to the server.
    pub(crate) log_asks_of_server: bool,
    /// What each route is called in the log, the statistics and the rules: its `name`, or
    /// `<host>`, `<host>_2`, ...
    pub(crate) route_names: Vec<String>,
    /// The routes whose servers take their state from a file of their own: the name and the file
    /// (`server_state`). Read at start by the process.
    pub(crate) state_files: Vec<(String, std::path::PathBuf)>,
    /// The routes by those names.
    pub(crate) routes_by_name: std::collections::HashMap<String, usize>,
    /// What each site is called (by `SiteId::index`): its host, or `<host>@<address>`.
    pub(crate) site_keys: Vec<String>,
    /// Proxies before us whose word about the client counts.
    pub(crate) trusted_proxies: uniproxy_config::model::Trusted,
    /// Origin of the millisecond clock the rate limiters use.
    pub(crate) epoch: std::time::Instant,
    /// Pending ACME HTTP-01 challenges, served at `/.well-known/acme-challenge/<token>`.
    pub(crate) acme: Option<uniproxy_acme::ChallengeStore>,
    /// The `resolvers` sections that `do-resolve` asks.
    pub(crate) lookups: Arc<uniproxy_core::names::lookup::LookupSet>,
    /// Per site: does it have HTTPS (for the HTTP→HTTPS redirect)?
    pub(crate) https_sites: Vec<bool>,
    /// The HTTPS listener's port, when there is one.
    pub(crate) https_port: Option<u16>,
    /// The `alt-svc` field that tells of HTTP/3, if it is there.
    pub(crate) alt_svc: Option<Vec<u8>>,
    /// Per site: ACLs and `http_request` / `http_response` rules.
    pub(crate) site_rules: Vec<SiteRules>,
    /// Per site: whether clients are asked for a certificate (`client_auth`), and whether they must
    /// have one (`verify: required`).
    pub(crate) client_auth: Vec<Option<bool>>,
    /// Per site: the response cache (each thread has one of its own, in front of the one on the disk).
    pub(crate) site_caches: Vec<Option<caches::SiteCaches>>,
    /// Per route: what stands for it in the keys of the caches.
    pub(crate) route_marks: Vec<caches::Mark>,
    /// Stick tables by name, shared by all threads.
    pub(crate) stick_tables: Arc<crate::stick::Tables>,
    /// Requests have state that outlives their rules (`crate::txn`).
    pub(crate) keeps_state: bool,
    /// `tracing`; `None` without the block.
    pub(crate) tracing: Option<crate::trace::Tracer>,
    /// Userlists by name (`http_auth(<name>)`).
    pub(crate) userlists: std::collections::HashMap<String, Arc<uniproxy_auth::Userlist>>,
    /// Non-fatal findings while building (plaintext passwords, ...), for the operator.
    pub warnings: Vec<String>,
    /// Per route: (`http_request`, `http_response`) rules.
    pub(crate) route_rules: Vec<(uniproxy_rules::RuleSet, uniproxy_rules::RuleSet)>,
    /// Per route: implicit SPOE `on-server-session` rules (run once a backend connection opens).
    pub(crate) route_on_server: Vec<uniproxy_rules::RuleSet>,
    /// Makes the statistics pages; `None`: no route has one.
    pub(crate) stats_office: Option<Office>,
    /// The routes with `by_name`: those that a request may name.
    pub(crate) routes_for_requests: std::collections::HashMap<String, usize>,
    /// Per route: its `if` or `unless`.
    pub(crate) route_conds: Vec<Option<uniproxy_acl::cond::Condition>>,
    /// Per route: whether its request rules look at the body.
    pub(crate) route_body: Vec<crate::site_opts::BodyWatch>,
    /// Per route: `use_server`, `force_persist` and `ignore_persist` (see `RoutePins`).
    pub(crate) route_pins: Vec<RoutePins>,
    /// The error pages the proxy generates itself (per site, over the built-ins).
    pub(crate) errors: crate::errors::ErrorStore,
    /// Per site: options, unique id and captures.
    pub(crate) site_ext: Vec<crate::site_opts::SiteExt>,
    /// Per route: `http-after-response` rules.
    pub(crate) route_after: Vec<uniproxy_rules::RuleSet>,
    /// How large the body of a request may be.
    pub(crate) body_most: crate::body_most::BodyMost,
    /// Who is asked before a request goes on.
    pub(crate) forward_auth: crate::forward_auth::ForwardAuths,
    /// Which requests need a signature.
    pub(crate) signed: crate::signed::AllLinks,
    /// Per route: the FastCGI application of its servers.
    pub(crate) route_fastcgi: Vec<Option<Arc<crate::fastcgi::App>>>,
    /// Per route: its `stick:` rules, when it has any.
    pub(crate) route_sticks: Vec<Option<Box<crate::stick::RouteSticks>>>,
}

impl HttpService {
    /// Whether a rule asks for the standing of the client's certificate (`do-ocsp-request`).
    pub fn checks_certs(&self) -> bool {
        self.site_rules.iter().map(|s| &s.req).chain(self.route_rules.iter().map(|(req, _)| req)).any(uniproxy_rules::RuleSet::checks_certs)
    }

    /// Sends the spans that are queued and waits for it, `limit` at most: for the end of the
    /// process. It blocks the thread. `false`: the time was over.
    pub fn flush_traces(&self, limit: Duration) -> bool {
        self.tracing.as_ref().is_none_or(|t| t.exporter().flush(limit))
    }

    /// The spans that the collector has taken, and those that were dropped.
    pub fn trace_counts(&self) -> (u64, u64) {
        self.tracing.as_ref().map_or((0, 0), |t| (t.exporter().sent(), t.exporter().dropped()))
    }

    /// Whether a route is a statistics page: then somebody has to [`HttpService::show_statistics`].
    pub fn has_statistics(&self) -> bool {
        self.stats_office.is_some()
    }

    /// Who knows the servers, for the statistics pages. Until then they answer 503. Returns what the
    /// operator should know.
    pub fn show_statistics(&self, keeper: Arc<dyn uniproxy_core::stats_page::Keeper>) -> Result<Vec<String>, String> {
        self.stats_office.as_ref().map_or_else(|| Ok(Vec::new()), |office| office.open(keeper))
    }

    /// The lookups of the `resolvers` sections, for `do-resolve`.
    pub fn with_lookups(mut self, lookups: Arc<uniproxy_core::names::lookup::LookupSet>) -> Self {
        self.lookups = lookups;
        self
    }

    /// Serves ACME HTTP-01 challenges from `store` on plain HTTP, before routing.
    pub fn with_acme_challenges(mut self, store: uniproxy_acme::ChallengeStore) -> Self {
        self.acme = Some(store);
        self
    }

    /// The crt-list lines that the HTTPS listener serves with. (The sites behind it are those of plain
    /// HTTP as well, where nobody can show a certificate.)
    pub fn with_crt_lists(mut self, list: std::sync::Arc<uniproxy_tls::CrtShared>) -> Self {
        for front in [FrontId::HTTP, FrontId::HTTPS] {
            self.frontends[front.index()].crt = Some(list.clone());
        }
        self
    }

    /// Declares which sites of the main addresses are served over HTTPS on `port`; plain-HTTP requests
    /// for them are redirected unless the site says `http: serve`.
    pub fn with_https(mut self, hosts_with_https: &[String], port: u16) -> Self {
        let is_there = |site: &Site| site.listener.is_none() && hosts_with_https.contains(&site.host);
        self.https_sites = self.router.sites().iter().map(is_there).collect();
        self.https_port = Some(port);
        self
    }

    /// The limits shared by the frontends of the process, as the runtime API changes them.
    pub fn global(&self) -> Arc<uniproxy_core::gate::Global> {
        self.gate(FrontId::HTTP).global().clone()
    }

    pub(crate) fn frontend(&self, front: FrontId) -> &Frontend {
        &self.frontends[front.index()]
    }

    pub(crate) fn gate(&self, front: FrontId) -> &Arc<uniproxy_core::gate::Gate> {
        &self.frontend(front).gate
    }

    /// A listener of a frontend, which `shutdown frontend` closes.
    pub fn attach_listener(&self, front: FrontId, listener: uniproxy_rt::CloseHandle) {
        self.gate(front).attach(listener);
    }

    /// The servers that track one outside of the sites, for whoever has all of them.
    pub fn outside_tracks(&self) -> &[(Arc<uniproxy_core::lb::Server>, uniproxy_config::model::Track)] {
        &self.tracks
    }

    /// The server called `server` of the route called `route`.
    pub fn server_called(&self, route: &str, server: &str) -> Option<Arc<uniproxy_core::lb::Server>> {
        let RouteRt::Proxy(p) = &self.routes[*self.routes_by_name.get(route)?] else { return None };
        p.pool.servers().iter().find(|s| s.name() == server).cloned()
    }

    /// One of its addresses that is counted by itself.
    pub fn count_socket(&mut self, socket: Arc<uniproxy_core::sockets::Socket>) {
        self.sockets.push(socket);
    }

    /// The counters and the servers, for the statistics and the runtime API.
    pub fn overview(&self) -> Overview {
        Overview {
            mode: overview::Mode::Http,
            stats: self.stats.clone(),
            frontends: self.frontends.iter().map(|f| f.gate.clone()).collect(),
            backends: self.backends.clone(),
            sockets: self.sockets.clone(),
        }
    }

    /// Whether a rule marks packets (`set-fc-mark`, `set-bc-mark`), which takes a right that few processes have.
    pub fn marks_packets(&self) -> bool {
        self.frontends.iter().filter_map(|f| f.rules.as_ref()).any(|f| f.rules.marks_packets())
            || self.site_rules.iter().any(|s| s.req.marks_packets())
            || self.route_rules.iter().any(|(req, _)| req.marks_packets())
    }

    /// The stick tables by name, and when the clock of their entries began.
    pub fn stick_tables(&self) -> (Arc<crate::stick::Tables>, std::time::Instant) {
        (self.stick_tables.clone(), self.epoch)
    }

    /// Maps and the files of ACLs.
    pub fn lists(&self) -> &Arc<uniproxy_acl::lists::Lists> {
        &self.opts.lists
    }

    /// The servers of every route that has any.
    pub fn pools(&self) -> impl Iterator<Item = &Arc<Pool>> {
        self.routes.iter().filter_map(|r| r.proxy()).map(|p| &p.pool)
    }

    /// What the configuration says of the route of that name, if it goes to servers.
    pub fn proxy(&self, route: &str) -> Option<&uniproxy_config::model::Proxy> {
        self.proxy_with_acls(route).map(|(proxy, _)| proxy)
    }

    fn proxy_with_acls(&self, route: &str) -> Option<(&uniproxy_config::model::Proxy, &uniproxy_acl::cond::AclSet)> {
        let id = self.router.route_ids().nth(*self.routes_by_name.get(route)?)?;
        let Action::Proxy(proxy) = &self.router.route_config(id).action else { return None };
        Some((proxy, &self.site_rules[self.router.site_of(id).index()].acls))
    }

    /// What a server that joins `route` while the proxy runs is made of.
    pub fn newcomer(&self, route: &str, wanted: &Wanted, addrs: Addrs) -> Result<Newcomer, String> {
        let (proxy, acls) = self.proxy_with_acls(route).ok_or("No such backend.")?;
        let cookie = build::cookie_of(proxy, &wanted.backend, &addrs);
        let mut newcomer = Newcomer::new(wanted, addrs, (&proxy.health, &proxy.server_socket), acls, self.opts.config_dir.clone())?;
        newcomer.spec.cookie = cookie;
        newcomer.spec.dynamic = matches!(wanted.backend.cookie, uniproxy_config::model::ServerCookie::Derived);
        newcomer.alert = self.route_alert(route);
        Ok(newcomer)
    }

    /// The alerts of a route, as its checks have them.
    fn route_alert(&self, route: &str) -> Option<uniproxy_core::mail::Alert> {
        let index = *self.routes_by_name.get(route)?;
        self.routes.get(index)?.proxy()?.checks.alert().cloned()
    }

    /// The health checks of every route that has servers (run them on one thread).
    /// The routes with a `server_state` file of their own, by their statistics name.
    pub fn state_files(&self) -> Vec<(String, std::path::PathBuf)> {
        self.state_files.clone()
    }

    pub fn health_tasks(&self) -> impl Iterator<Item = (Arc<Pool>, Checks)> {
        self.routes.iter().filter_map(|r| r.proxy()).map(|p| (p.pool.clone(), p.checks.clone()))
    }
}

/// How often [`Worker::sweep`] looks.
const SWEEP: std::time::Duration = std::time::Duration::from_secs(5);

/// Per-thread state: pickers for every route and the idle server connections.
pub struct Worker {
    pub(crate) svc: Arc<HttpService>,
    pub(crate) pickers: Vec<Option<Picker>>,
    /// Per route: how large its answers are.
    pub(crate) sizes: Vec<crate::exchange::Sizes>,
    pub(crate) idle: IdlePool,
    /// The HTTP/2 connections to servers.
    pub(crate) sessions: Rc<crate::h2::Sessions>,
    /// This thread's handles, by logger index; `None` when there is no logger at all.
    pub(crate) log: Option<Vec<uniproxy_log::LogHandle>>,
    pub(crate) stats: Rc<uniproxy_stats::ThreadStats>,
    pub(crate) thread_index: usize,
    /// Requests that this thread has seen.
    requests: std::cell::Cell<u64>,
    /// Per site: this thread's response cache.
    pub(crate) caches: Vec<Option<uniproxy_cache::Cache>>,
    /// The files that this thread has sent lately.
    pub(crate) shelf: crate::files::Shelf,
}

impl Worker {
    /// The client at `ends` got no further than its PROXY header or its TLS handshake. Who left by
    /// itself is not worth a line: it is a port scanner, or a load balancer that looks whether the
    /// port is open.
    pub(crate) fn lost(&self, ends: Ends, front: FrontId, error: ConnError) {
        if let (Some(logs), Some(spec)) = (self.log.as_ref(), self.svc.log.global.as_ref())
            && !error.left()
            && let Some(log) = logs.get(spec.handle)
        {
            spec.failures.write(log, self.svc.gate(front).name(), ends, error);
        }
    }

    /// `log`: this thread's handles of the access log, by logger index, or `None` to disable
    /// access logging.
    pub fn new(svc: Arc<HttpService>, thread_index: usize, log: Option<Vec<uniproxy_log::LogHandle>>) -> Worker {
        let pickers = svc
            .routes
            .iter()
            .map(|r| r.proxy().map(|p| p.pool.picker(thread_index)))
            .collect();
        let idle = IdlePool::new(svc.opts.max_idle_per_server);
        let stats = Rc::new(svc.stats.thread(thread_index).expect("one HTTP worker per thread index"));
        let caches: Vec<Option<uniproxy_cache::Cache>> = svc.site_caches.iter().map(|c| c.as_ref()?.of_thread()).collect();
        uniproxy_cache::register(svc.site_keys.iter().zip(&caches).filter_map(|(host, cache)| Some((host.clone(), cache.clone()?))).collect());
        let sessions = Rc::new(crate::h2::Sessions::new(svc.opts.h2_client.clone()));
        let shelf = crate::files::Shelf::new(svc.opts.threads, svc.opts.open_files);
        let sizes = svc.routes.iter().map(|_| Default::default()).collect();
        Worker { svc, pickers, sizes, idle, sessions, log, stats, thread_index, requests: std::cell::Cell::new(0), caches, shelf }
    }

    /// The number of the next request: no other thread of the process gives the same one.
    pub(crate) fn number(&self) -> u64 {
        let n = self.requests.get();
        self.requests.set(n + 1);
        n * self.svc.stats.threads() as u64 + self.thread_index as u64
    }

    /// Closes idle connections to servers when their time is over. Runs for as long as the
    /// worker does.
    pub async fn sweep(self: Rc<Self>) {
        loop {
            uniproxy_rt::sleep(SWEEP).await;
            self.idle.sweep(uniproxy_rt::now());
        }
    }

    /// The counters of a frontend.
    pub(crate) fn counters(&self, front: FrontId) -> uniproxy_stats::FrontendCounters<'_> {
        self.stats.frontend(self.svc.frontend(front).counters)
    }
}
