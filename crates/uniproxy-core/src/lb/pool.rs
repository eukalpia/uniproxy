//! The pool of one backend: its servers, algorithm and options.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64};
use std::time::Duration;

use super::Algo;
use super::hashed::HashOptions;
use super::history::History;
use super::keys::name_key;
use super::picker::Picker;
use super::place::{Addrs, Place};
use super::queue::{Numbers, WaitQueue};
use super::server::{AdminState, NEVER, Server, monotonic_ms, next_number};
use crate::announce::Introduction;
use crate::upstream::ServerTls;
use uniproxy_config::model::Backend;

/// Опции пула (HTTP-маршрута): `allbackups` и `fullconn` (см. [`Pool::with_options`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    /// Резервные серверы: все, а не только первый доступный (HAProxy `allbackups`).
    pub allbackups: bool,
    /// Число соединений, при котором `minconn` серверов достигает `max_connections`.
    pub fullconn: Option<u32>,
    /// `hash-type` and `hash-balance-factor`; read only by the hashing balancers.
    pub hash: HashOptions,
}

impl Default for PoolOptions {
    fn default() -> Self {
        PoolOptions { allbackups: true, fullconn: None, hash: HashOptions::default() }
    }
}

/// Описание сервера для [`Pool::with_limits`].
#[derive(Debug, Clone)]
pub struct ServerSpec {
    pub addrs: Addrs,
    pub weight: u16,
    pub backup: bool,
    /// `None` — без лимита.
    pub max_connections: Option<u32>,
    /// TLS к серверу; `None` — обычный TCP.
    pub tls: Option<ServerTls>,
    /// HTTP/2 to the server (see [`Server::http2`]).
    pub http2: bool,
    /// PROXY header sent first on each new connection (see [`Server::introduction`]).
    pub send_proxy: Introduction,
    /// Starts in maintenance (HAProxy `disabled`): no traffic until the admin state is set to ready.
    pub disabled: bool,
    /// HAProxy `maxqueue`: how many of the requests meant for this server may wait for it when it
    /// is full. The balancer finds a server for the rest. 0: any number may.
    pub maxqueue: u32,
    /// HAProxy `slowstart`; `None` — нет.
    pub slowstart: Option<Duration>,
    /// Значение persistence-cookie, которое называет этот сервер; `None` — нет.
    pub cookie: Option<String>,
    /// `minconn`; `None` — лимит статический.
    pub minconn: Option<u32>,
    /// HAProxy `on-marked-down shutdown-sessions`: its sessions end when it goes out of service.
    pub cut_when_down: bool,
    /// HAProxy `on-marked-up shutdown-backup-sessions`: those of the backup servers end when it is
    /// back. Nothing for a backup server.
    pub cut_backups_when_back: bool,
    /// HAProxy `max-reuse`: requests after the first one that a connection to it may carry.
    pub max_reuse: Option<u32>,
    /// `name`: what it is called; `None`: as its address.
    pub name: Option<String>,
}

impl ServerSpec {
    /// A plain server of weight 1 without limits.
    pub fn new(addrs: impl Into<Addrs>) -> ServerSpec {
        ServerSpec {
            addrs: addrs.into(),
            weight: 1,
            backup: false,
            max_connections: None,
            tls: None,
            http2: false,
            send_proxy: Introduction::default(),
            disabled: false,
            maxqueue: 0,
            slowstart: None,
            cookie: None,
            minconn: None,
            cut_when_down: false,
            cut_backups_when_back: false,
            max_reuse: None,
            name: None,
        }
    }

    /// The server at `addrs` that `b` of the configuration stands for; `send_proxy` is how it is
    /// told of its clients. The cookie is not set: it depends on the route.
    pub fn of(b: &Backend, addrs: Addrs, tls: Option<ServerTls>, send_proxy: Introduction) -> ServerSpec {
        ServerSpec {
            addrs,
            weight: b.weight,
            backup: b.backup,
            max_connections: b.max_connections,
            tls,
            http2: b.http2,
            send_proxy,
            disabled: b.disabled,
            maxqueue: b.maxqueue,
            slowstart: b.slowstart,
            cookie: None,
            minconn: b.minconn,
            cut_when_down: b.shutdown_when_down,
            cut_backups_when_back: b.shutdown_backups_when_up,
            max_reuse: b.max_reuse,
            name: b.name.clone(),
        }
    }
}

/// Пул серверов одного бэкенда. Разделяется через `Arc`, без блокировок на пути выбора.
pub struct Pool {
    pub(super) servers: Vec<Arc<Server>>,
    pub(super) algo: Algo,
    pub(super) queue: Arc<WaitQueue>,
    pub(super) numbers: Numbers,
    /// All backup servers are used, not only the first usable one.
    pub(super) allbackups: bool,
    pub(super) hash: HashOptions,
}

impl Pool {
    /// Создаёт пул. Каждый сервер стартует `up`.
    pub fn new(servers: Vec<(SocketAddr, u16, bool)>, balance: Algo) -> Arc<Pool> {
        let specs = servers
            .into_iter()
            .map(|(addr, weight, backup)| ServerSpec { weight, backup, ..ServerSpec::new(addr) })
            .collect();
        Pool::with_limits(specs, balance)
    }

    /// Как [`Pool::new`], с лимитом соединений на сервер.
    pub fn with_limits(servers: Vec<ServerSpec>, balance: Algo) -> Arc<Pool> {
        Pool::with_options(servers, balance, PoolOptions::default())
    }

    /// Как [`Pool::with_limits`], с опциями пула (`allbackups`, `fullconn`).
    ///
    /// Без `allbackups` резервная группа — только первый доступный резервный сервер.
    pub fn with_options(servers: Vec<ServerSpec>, balance: Algo, opts: PoolOptions) -> Arc<Pool> {
        let queue = Arc::new(WaitQueue::default());
        let beconn = Arc::new(AtomicU32::new(0));
        let fullconn = opts.fullconn.unwrap_or(0);
        let cutters: Vec<bool> = servers.iter().map(|sp| sp.cut_backups_when_back && !sp.backup).collect();
        let names = super::names(servers.iter().map(ServerSpec::wanted_name));
        let servers: Vec<_> = servers
            .into_iter()
            .zip(names)
            .map(|(sp, name)| {
                Arc::new(Server {
                    name: name.into_boxed_str(),
                    key: name_key(&sp.addrs.name),
                    place: Place::new(sp.addrs),
                    told_at_ms: AtomicU64::new(NEVER),
                    initial_weight: sp.weight,
                    weight: AtomicU16::new(sp.weight),
                    backup: sp.backup,
                    max_connections: AtomicU32::new(sp.max_connections.unwrap_or(0)),
                    admin: AtomicU8::new(if sp.disabled { AdminState::Maint } else { AdminState::Ready } as u8),
                    inherited_admin: AtomicU8::new(AdminState::Ready as u8),
                    checks: AtomicBool::new(true),
                    slowstart_ms: sp.slowstart.map_or(0, |d| d.as_millis().min(u32::MAX as u128) as u32),
                    up_at_ms: AtomicU64::new(NEVER),
                    tls: sp.tls,
                    http2: sp.http2,
                    send_proxy: sp.send_proxy,
                    max_reuse: sp.max_reuse,
                    active: AtomicU32::new(0),
                    up: AtomicBool::new(true),
                    history: History::from(monotonic_ms()),
                    agent_down: AtomicBool::new(false),
                    agent_configured: AtomicBool::new(false),
                    agent_enabled: AtomicBool::new(true),
                    queue: queue.clone(),
                    own_queue: WaitQueue::default(),
                    maxqueue: sp.maxqueue,
                    passive: crate::passive::Passive::default(),
                    checked: AtomicBool::new(false),
                    cookie: sp.cookie.map(|c| c.into_bytes().into_boxed_slice()),
                    minconn: sp.minconn.unwrap_or(0),
                    fullconn,
                    beconn: beconn.clone(),
                    tracked: OnceLock::new(),
                    number: next_number(),
                    cuts: AtomicU32::new(0),
                    cut_when_down: sp.cut_when_down,
                    cut_when_back: OnceLock::new(),
                    followers: Mutex::new(Vec::new()),
                })
            })
            .collect();
        for (server, _) in servers.iter().zip(cutters).filter(|(_, cuts)| *cuts) {
            let backups = servers.iter().filter(|s| s.backup).map(Arc::downgrade).collect();
            server.cut_when_back.set(backups).expect("set once, here");
        }
        Arc::new(Pool { servers, algo: balance, queue, numbers: Numbers::default(), allbackups: opts.allbackups, hash: opts.hash })
    }

    /// The most requests that waited in the pool's own queue at once (`qmax` of `show stat`).
    /// Queues of single servers are not counted.
    pub fn queued_most(&self) -> usize {
        self.queue.most()
    }

    /// `clear counters`: the longest line of the pool starts again from the line as it is.
    pub fn clear_queued_most(&self) {
        self.queue.clear_most();
        self.servers.iter().for_each(|s| s.own_queue.clear_most());
    }

    /// Запросов, ждущих места: в очереди пула и в очередях серверов (все потоки).
    pub fn queued(&self) -> usize {
        self.queue.len() + self.servers.iter().map(|s| s.queued()).sum::<usize>()
    }

    /// Those of them that any server will do for.
    pub fn queued_for_any(&self) -> usize {
        self.queue.len()
    }

    pub fn servers(&self) -> &[Arc<Server>] {
        &self.servers
    }

    pub fn algo(&self) -> Algo {
        self.algo
    }

    /// Создаёт выборщик для потока `thread_index`. У каждого потока свой.
    pub fn picker(self: &Arc<Self>, thread_index: usize) -> Picker {
        Picker::new(Arc::clone(self), thread_index)
    }
}
