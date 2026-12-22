//! The pool of one backend: its servers, algorithm and options.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use super::Algo;
use super::hashed::HashOptions;
use super::keys::addr_key;
use super::picker::Picker;
use super::queue::WaitQueue;
use super::server::{Addrs, NEVER, Server};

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
    pub addr: SocketAddr,
    /// Other addresses of its name (see [`Addrs`]).
    pub others: Vec<SocketAddr>,
    pub weight: u16,
    pub backup: bool,
    /// `None` — без лимита.
    pub max_connections: Option<u32>,
    /// TLS к серверу; `None` — обычный TCP.
    pub tls: Option<crate::upstream::ServerTls>,
    /// HTTP/2 to the server (see [`Server::http2`]).
    pub http2: bool,
    /// HAProxy `slowstart`; `None` — нет.
    pub slowstart: Option<Duration>,
    /// Значение persistence-cookie, которое называет этот сервер; `None` — нет.
    pub cookie: Option<String>,
    /// `minconn`; `None` — лимит статический.
    pub minconn: Option<u32>,
}

impl ServerSpec {
    /// A plain server of weight 1 without limits.
    pub fn new(addrs: impl Into<Addrs>) -> ServerSpec {
        let Addrs { first, others } = addrs.into();
        ServerSpec {
            addr: first,
            others,
            weight: 1,
            backup: false,
            max_connections: None,
            tls: None,
            http2: false,
            slowstart: None,
            cookie: None,
            minconn: None,
        }
    }
}

/// Пул серверов одного бэкенда. Разделяется через `Arc`, без блокировок на пути выбора.
pub struct Pool {
    pub(super) servers: Vec<Arc<Server>>,
    pub(super) algo: Algo,
    pub(super) queue: Arc<WaitQueue>,
    /// All backup servers are used, not only the first usable one.
    pub(super) allbackups: bool,
    pub(super) hash: HashOptions,
}

impl Pool {
    /// Создаёт пул. Каждый сервер стартует `up`.
    ///
    /// # Panics
    /// Если вес сервера равен 0. Конфиг гарантирует диапазон 1..=256.
    pub fn new(servers: Vec<(SocketAddr, u16, bool)>, balance: Algo) -> Arc<Pool> {
        let specs = servers
            .into_iter()
            .map(|(addr, weight, backup)| ServerSpec { weight, backup, ..ServerSpec::new(addr) })
            .collect();
        Pool::with_limits(specs, balance)
    }

    /// Как [`Pool::new`], с лимитом соединений на сервер.
    ///
    /// # Panics
    /// Если вес сервера равен 0.
    pub fn with_limits(servers: Vec<ServerSpec>, balance: Algo) -> Arc<Pool> {
        Pool::with_options(servers, balance, PoolOptions::default())
    }

    /// Как [`Pool::with_limits`], с опциями пула (`allbackups`, `fullconn`).
    ///
    /// Без `allbackups` резервная группа — только первый доступный резервный сервер.
    ///
    /// # Panics
    /// Если вес сервера равен 0.
    pub fn with_options(servers: Vec<ServerSpec>, balance: Algo, opts: PoolOptions) -> Arc<Pool> {
        let queue = Arc::new(WaitQueue::default());
        let beconn = Arc::new(AtomicU32::new(0));
        let fullconn = opts.fullconn.unwrap_or(0);
        let servers = servers
            .into_iter()
            .map(|sp| {
                assert!(sp.weight > 0, "server {}: weight must be positive", sp.addr);
                Arc::new(Server {
                    addr: sp.addr,
                    others: sp.others,
                    answers_at: AtomicUsize::new(0),
                    told_at_ms: AtomicU64::new(NEVER),
                    initial_weight: sp.weight,
                    weight: AtomicU16::new(sp.weight),
                    backup: sp.backup,
                    max_connections: AtomicU32::new(sp.max_connections.unwrap_or(0)),
                    admin: AtomicU8::new(0),
                    checks: AtomicBool::new(true),
                    slowstart_ms: sp.slowstart.map_or(0, |d| d.as_millis().min(u32::MAX as u128) as u32),
                    up_at_ms: AtomicU64::new(NEVER),
                    tls: sp.tls,
                    http2: sp.http2,
                    active: AtomicU32::new(0),
                    up: AtomicBool::new(true),
                    agent_down: AtomicBool::new(false),
                    queue: queue.clone(),
                    key: addr_key(sp.addr),
                    passive: crate::passive::Passive::default(),
                    cookie: sp.cookie.map(|c| c.into_bytes().into_boxed_slice()),
                    minconn: sp.minconn.unwrap_or(0),
                    fullconn,
                    beconn: beconn.clone(),
                })
            })
            .collect();
        Arc::new(Pool { servers, algo: balance, queue, allbackups: opts.allbackups, hash: opts.hash })
    }

    /// Запросов, ждущих места в очереди пула (все потоки).
    pub fn queued(&self) -> usize {
        self.queue.len.load(Relaxed)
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
