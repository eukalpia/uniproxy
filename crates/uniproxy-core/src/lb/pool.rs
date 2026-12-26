//! The pool of one backend: its servers, algorithm and options.

use std::net::SocketAddr;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use uniproxy_addr::Addr;

use super::Algo;
use super::dyncookie::DynamicCookies;
use super::hashed::HashOptions;
use super::idle::IdleSpec;
use super::list::List;
use super::picker::Picker;
use super::place::Addrs;
use super::queue::Line;
use super::server::{Server, Shared, stick_id};
use super::tables::Tables;
use crate::cut::Why;
use crate::announce::Introduction;
use crate::upstream::ServerTls;
use crate::way::Way;
use uniproxy_config::model::{Backend, ServerSocket};

/// HAProxy's automatic `fullconn` (proxy.c): 10 % of the sum of the maxconn of the frontends that
/// reach the backend, rounded up, and at least 1.
pub fn auto_fullconn(frontends_maxconn: u64) -> u32 {
    (frontends_maxconn.div_ceil(10)).clamp(1, u64::from(u32::MAX)) as u32
}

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
    /// HAProxy `strict-maxconn`: it never has more connections than that, idle ones included.
    pub strict: bool,
    /// TLS к серверу; `None` — обычный TCP.
    pub tls: Option<ServerTls>,
    /// How the connections to it are made; `None`: nothing special.
    pub way: Option<Arc<Way>>,
    /// HTTP/2 to the server (see [`Server::http2`]).
    pub http2: bool,
    /// Never a WebSocket over HTTP/2.
    pub websocket_h1: bool,
    /// HAProxy `idle-ping`: over HTTP/2 it is asked whether it is there when it has said nothing for so long.
    pub idle_ping: Option<Duration>,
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
    /// HAProxy `pool-max-conn` and `pool-purge-delay`, as far as the server says them itself.
    pub idle: IdleSpec,
    /// `non-stick`: no stick entry is written for what this server answers.
    pub non_stick: bool,
    /// HAProxy `redir` (see [`Server::redirect`]).
    pub redirect: Option<Arc<str>>,
    /// `name`: what it is called; `None`: as its address.
    pub name: Option<String>,
    /// While the backend has dynamic cookies, such a one names it instead of `cookie`.
    pub dynamic: bool,
    /// HAProxy `id`: the number of the server in its backend. 0: the position in the list, 1 for the
    /// first (what a server without a configured number gets).
    pub number: u32,
    /// HAProxy `guid`: the name of the server in the whole configuration.
    pub guid: Option<Box<str>>,
}

impl ServerSpec {
    /// A plain server of weight 1 without limits.
    pub fn new(addrs: impl Into<Addrs>) -> ServerSpec {
        ServerSpec {
            addrs: addrs.into(),
            weight: 1,
            backup: false,
            max_connections: None,
            strict: false,
            idle_ping: None,
            tls: None,
            way: None,
            http2: false,
            websocket_h1: false,
            send_proxy: Introduction::default(),
            disabled: false,
            maxqueue: 0,
            slowstart: None,
            cookie: None,
            minconn: None,
            cut_when_down: false,
            cut_backups_when_back: false,
            max_reuse: None,
            idle: IdleSpec::default(),
            non_stick: false,
            redirect: None,
            name: None,
            dynamic: false,
            number: 0,
            guid: None,
        }
    }

    /// The server at `addrs` that `b` of the configuration stands for, on a route with this
    /// `server_socket`; `send_proxy` is how it is told of its clients. The cookie is not set: it
    /// depends on the route.
    pub fn of(b: &Backend, socket: &ServerSocket, addrs: Addrs, tls: Option<ServerTls>, send_proxy: Introduction) -> ServerSpec {
        ServerSpec {
            addrs,
            weight: b.weight,
            backup: b.backup,
            max_connections: b.max_connections,
            strict: b.strict_max_connections,
            idle_ping: b.idle_ping,
            tls,
            way: crate::way::options(b.socket_as(socket)),
            http2: b.http2,
            websocket_h1: b.websocket_h1,
            send_proxy,
            disabled: b.disabled,
            maxqueue: b.maxqueue,
            slowstart: b.slowstart,
            cookie: None,
            minconn: b.minconn,
            cut_when_down: b.shutdown_when_down,
            cut_backups_when_back: b.shutdown_backups_when_up,
            max_reuse: b.max_reuse,
            idle: IdleSpec { most: b.pool_max_conn, age: b.pool_purge_delay },
            non_stick: b.non_stick,
            redirect: b.redirect.as_deref().map(Into::into),
            dynamic: false,
            name: b.name.clone(),
            number: b.id,
            guid: b.guid.as_ref().map(|g| g.value.as_str().into()),
        }
    }
}

/// Пул серверов одного бэкенда. Разделяется через `Arc`, без блокировок на пути выбора.
pub struct Pool {
    pub(super) list: List,
    pub(super) algo: Algo,
    /// All backup servers are used, not only the first usable one.
    pub(super) allbackups: bool,
    pub(super) hash: HashOptions,
    /// The hash table, if `hash` needs one.
    pub(super) tables: Arc<Tables>,
    /// Some server gets a PROXY header that says something of the request.
    introduces: AtomicBool,
    /// What each server gets of the pool.
    pub(super) shared: Shared,
    origin: OnceLock<Origin>,
}

/// The backend whose servers a pool has, as the configuration has it.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub name: String,
    /// Its number (HAProxy `id`).
    pub id: u32,
    pub is_http: bool,
    /// Where its clients come in, if that is one with it.
    pub listener: Option<Addr>,
}

/// Why a server cannot be [added](Pool::add).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameTaken;

impl fmt::Display for NameTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Already exists a server with the same name in backend.")
    }
}

/// Why a server cannot be [removed](Pool::remove). The texts are HAProxy's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stays {
    /// A rule of the configuration, or a server that tracks it, names it.
    Named,
    NotInMaintenance,
    InUse,
    /// Somebody else has removed it.
    Gone,
}

impl fmt::Display for Stays {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Stays::Named => "This server cannot be removed at runtime due to other configuration elements pointing to it.",
            Stays::NotInMaintenance => "Only servers in maintenance mode can be deleted.",
            Stays::InUse => "Server still has connections attached to it, cannot remove it.",
            Stays::Gone => "No such server.",
        })
    }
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
        Pool::with_cookies(servers, balance, opts, None)
    }

    /// [`Pool::with_options`] for a backend with cookies.
    pub fn with_cookies(servers: Vec<ServerSpec>, balance: Algo, opts: PoolOptions, cookies: Option<Arc<DynamicCookies>>) -> Arc<Pool> {
        let names = super::names(servers.iter().map(ServerSpec::wanted_name));
        let pool = Arc::new_cyclic(|pool: &Weak<Pool>| {
            let shared = Shared::new(pool.clone(), opts.fullconn.unwrap_or(0), cookies);
            let introduces = servers.iter().any(|s| s.send_proxy.asks());
            servers.iter().for_each(|spec| shared.expect(spec));
            let servers = servers.into_iter().zip(names).enumerate().map(|(at, (spec, name))| {
                let id = if spec.number == 0 { at as u32 + 1 } else { spec.number };
                Arc::new(Server::new(spec, name, id, &shared))
            });
            Pool {
                list: List::new(servers.collect()),
                algo: balance,
                allbackups: opts.allbackups,
                hash: opts.hash,
                tables: Arc::default(),
                introduces: introduces.into(),
                shared,
                origin: OnceLock::new(),
            }
        });
        pool.picker(0).prepare();
        pool
    }

    /// Says which backend it is of. Only the first call counts.
    pub fn is_of(&self, origin: Origin) {
        let _ = self.origin.set(origin);
    }

    pub fn origin(&self) -> Option<&Origin> {
        self.origin.get()
    }

    /// How many hash tables the pool has had (`hash-type map-based` and `consistent`).
    pub fn tables_built(&self) -> usize {
        self.tables.built()
    }

    /// `None`: the backend has no cookies at all.
    pub fn dynamic_cookies(&self) -> Option<&DynamicCookies> {
        self.shared.cookies.as_deref()
    }

    /// `set dynamic-cookie-key`. (A server that is just being added may still have a cookie of the key
    /// before; it is in maintenance until somebody enables it.)
    pub fn set_dynamic_key(&self, key: &[u8]) -> Result<(), &'static str> {
        if key.is_empty() {
            return Err("Dynamic cookie key must not be empty.");
        }
        self.dynamic_cookies().ok_or("This backend has no cookie.")?.set_key(key);
        self.servers().iter().for_each(|server| server.refresh_cookie());
        Ok(())
    }

    /// Adds a server while the proxy runs. As in HAProxy it is in maintenance at first, its checks
    /// and its agent are off, and its name must be a new one.
    pub fn add(&self, spec: ServerSpec) -> Result<Arc<Server>, NameTaken> {
        let name = spec.wanted_name();
        self.introduces.fetch_or(spec.send_proxy.asks(), Relaxed);
        self.shared.expect(&spec);
        self.list.change(|now| {
            // Two names with one stick id: as likely as to guess a number of 32 bits.
            if now.iter().any(|s| s.name() == name || s.stick_id() == stick_id(&name)) {
                return Err(NameTaken);
            }
            let id = match spec.number {
                0 => (1..).find(|id| now.iter().all(|s| s.id() != *id)).expect("fewer servers than numbers"),
                n if now.iter().all(|s| s.id() != n) => n,
                _ => return Err(NameTaken),
            };
            let server = Arc::new(Server::new(ServerSpec { disabled: true, ..spec }, name, id, &self.shared));
            // Set as they are: nobody knows the server yet, and the list is locked.
            server.checks.store(false, Relaxed);
            server.agent_enabled.store(false, Relaxed);
            let mut servers = now.to_vec();
            servers.insert(now.partition_point(|s| s.id() < id), server.clone());
            Ok((servers, server))
        })
    }

    /// Takes a server out while the proxy runs. It must be in maintenance, and nothing may use it
    /// or name it. Its name and its id are free again, and its idle connections are closed. A
    /// request that is just getting a place on it ends as usual. (While the list is locked, nothing may
    /// wait for somebody who wants to read it: nobody changes a server, or gets in line, in here.)
    pub fn remove(&self, server: &Arc<Server>) -> Result<(), Stays> {
        self.list.change(|now| {
            if !now.iter().any(|s| Arc::ptr_eq(s, server)) {
                return Err(Stays::Gone);
            }
            server.may_go()?;
            server.leave();
            server.end_sessions(Why::Killed);
            Ok((now.iter().filter(|s| !Arc::ptr_eq(s, server)).cloned().collect(), ()))
        })?;
        // For one who has just got in line for it.
        self.look_again();
        Ok(())
    }

    /// The most requests that waited for any server at once (`qmax` of `show stat`). Those who wait for
    /// one server are not counted.
    pub fn queued_most(&self) -> usize {
        self.line().any.most()
    }

    /// `clear counters`: the longest line of the pool starts again from the line as it is.
    pub fn clear_queued_most(&self) {
        self.line().any.clear_most();
        self.servers().iter().for_each(|s| s.own_queue.clear_most());
    }

    /// Запросов, ждущих места: любого сервера или своего (все потоки).
    pub fn queued(&self) -> usize {
        self.line().len()
    }

    /// Those of them that any server will do for.
    pub fn queued_for_any(&self) -> usize {
        self.line().any.now()
    }

    /// Whether some server is told of the request by a PROXY header.
    pub fn introduces(&self) -> bool {
        self.introduces.load(Relaxed)
    }

    pub(super) fn line(&self) -> &Line {
        &self.shared.line
    }

    /// Whether the limit of some server follows the load of the pool (`minconn`).
    pub(super) fn follows_load(&self) -> bool {
        self.shared.follows_load()
    }

    /// While some server is in its slowstart its limit rises by itself: how long until it is worth a look
    /// (HAProxy: a twentieth of the slowstart).
    pub(super) fn warms_up(&self) -> Option<Duration> {
        if !self.shared.warms_up.load(Relaxed) {
            return None;
        }
        let servers = self.servers();
        let steps = servers.iter().filter(|s| s.max_connections() > 0).filter_map(|s| s.warm_up()).map(|(_, ms)| ms / 20);
        steps.min().map(|ms| Duration::from_millis(ms.clamp(10, 1000)))
    }

    /// The servers as they are now, for whoever is not in a hurry: a [`Picker`] has a list of its
    /// own.
    pub fn servers(&self) -> Arc<[Arc<Server>]> {
        self.list.get()
    }

    /// The server with this [`id`](Server::id).
    pub fn server(&self, id: u32) -> Option<Arc<Server>> {
        let servers = self.servers();
        servers.binary_search_by_key(&id, |s| s.id()).ok().map(|at| servers[at].clone())
    }

    pub fn algo(&self) -> Algo {
        self.algo
    }

    /// Создаёт выборщик для потока `thread_index`. У каждого потока свой.
    pub fn picker(self: &Arc<Self>, thread_index: usize) -> Picker {
        Picker::new(Arc::clone(self), thread_index)
    }
}
