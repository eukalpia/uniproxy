//! The per-thread picker: eligibility snapshot, retries, queueing.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::model::Affinity;

use crate::stick::rules::Named;
use super::Algo;
use super::hashed::{HashMethod, bound};
use super::keys::{client_key, mix64};
use super::lease::Lease;
use super::list::Seat;
use super::pool::Pool;
use super::queue::{Joined, Patience, Takes, Waiting};
use super::ranks::Stay;
use super::server::Server;
use super::strategy::RrState;
use super::tables::Table;

/// Почему не удалось получить сервер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickError {
    /// Нет ни одного доступного (`up`, не в `avoid`) сервера.
    NoServer,
    /// Все доступные серверы заняты до `max_connections`, а очередь истекла.
    QueueTimeout,
    /// The server that the key belongs to is full, and as many wait for it as may.
    QueueFull,
}

/// What says which server a request is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meant<'a> {
    /// `use-server`: its number ([`Server::number`]).
    Number(u64),
    /// The value of a persistence cookie.
    Cookie(&'a [u8]),
    /// What a stick table keeps ([`Server::stick_id`]).
    Stick(Named),
}

impl Meant<'_> {
    fn is(self, server: &Server) -> bool {
        match self {
            Meant::Number(n) => server.number() == n,
            Meant::Cookie(value) => !value.is_empty() && server.cookie_id().is_some_and(|id| *id == *value),
            Meant::Stick(named) => named.is(server),
        }
    }
}

/// Результат одной попытки выбора.
pub(super) enum Attempt {
    Got(Lease),
    /// Доступные серверы есть, но все заняты.
    Full,
    None,
}

/// Выборщик одного потока. Не `Send`: состояние алгоритма принадлежит потоку.
pub struct Picker {
    pub(super) pool: Arc<Pool>,
    pub(super) thread_index: usize,
    /// The servers, as of the version beside them. All that is kept below for each server goes by
    /// its place in this list.
    servers: RefCell<Rc<[Arc<Server>]>>,
    version: Cell<u64>,
    /// Снимок допустимости серверов на один выбор. Один проход по `up` на весь выбор,
    /// чтобы все шаги алгоритма видели одно и то же.
    pub(super) eligible: RefCell<Vec<bool>>,
    /// Up servers of the tier in use, ignoring the avoid list.
    pub(super) tier: RefCell<Vec<bool>>,
    pub(super) rr: RefCell<RrState>,
    /// С какого сервера начинается поиск ничьей в least-conn.
    pub(super) lc_next: Cell<usize>,
    /// Состояние xorshift64 для `Random`. Никогда не ноль.
    pub(super) rng: Cell<u64>,
    /// The hash table of the pool for `map-based` and `consistent`, as this thread knows it.
    pub(super) table: RefCell<Table>,
    _not_send: PhantomData<Rc<()>>,
}

enum Snap {
    Some,
    Full,
    None,
}

pub(super) const RNG_SALT: u64 = 0x5851_f42d_4c95_7f2d;

impl Picker {
    pub(super) fn new(pool: Arc<Pool>, thread_index: usize) -> Picker {
        let (servers, version) = pool.list.copy();
        let n = servers.len();
        Picker {
            thread_index,
            servers: RefCell::new(servers),
            version: Cell::new(version),
            eligible: RefCell::new(vec![false; n]),
            tier: RefCell::new(vec![false; n]),
            rr: RefCell::new(RrState {
                mask: vec![false; n],
                current: vec![0; n],
                last_total: 0,
            }),
            lc_next: Cell::new(thread_index % n.max(1)),
            rng: Cell::new(mix64(thread_index as u64 ^ RNG_SALT) | 1),
            table: RefCell::default(),
            pool,
            _not_send: PhantomData,
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The servers of the pool as they are now.
    fn servers(&self) -> Rc<[Arc<Server>]> {
        if self.version.get() != self.pool.list.version() {
            self.refresh();
        }
        self.servers.borrow().clone()
    }

    /// Has the first hash table of the pool made, if it needs one, before there are requests that would wait
    /// for it.
    pub(super) fn prepare(&self) {
        let servers = self.servers();
        let hashes = matches!(self.pool.algo, Algo::Source | Algo::Hash) && self.pool.hash.method != HashMethod::Rendezvous;
        if hashes {
            let (mut elig, mut tier) = (self.eligible.borrow_mut(), self.tier.borrow_mut());
            self.snapshot(&servers, &mut tier, &mut elig, &[], Affinity::MaxConn);
            self.table.borrow_mut().sync(&self.pool.tables, self.pool.hash, &servers, &tier);
        }
    }

    /// Servers have come or gone: takes the new list, and begins anew with what is kept by place.
    #[cold]
    fn refresh(&self) {
        let (servers, version) = self.pool.list.copy();
        let n = servers.len();
        for of_each in [&self.eligible, &self.tier] {
            *of_each.borrow_mut() = vec![false; n];
        }
        *self.rr.borrow_mut() = RrState { mask: vec![false; n], current: vec![0; n], last_total: 0 };
        self.table.borrow_mut().forget();
        *self.servers.borrow_mut() = servers;
        self.version.set(version);
    }

    /// Выбирает сервер для клиента `client`. Серверы из `avoid` ([`Server::number`])
    /// пропускаются: так вызывающий код повторяет попытку на другом бэкенде.
    ///
    /// Допустимы только `up` серверы. Backup-серверы берутся, только если ни один
    /// основной сейчас не `up`. Если допустимых нет, возвращает `None`.
    ///
    /// Серверы, занятые до `max_connections`, пропускаются; если заняты все, тоже `None`
    /// (ждать места — [`Picker::pick_wait`]).
    /// Without an address (a client of a unix socket) [`Algo::Source`] takes the servers in turn.
    pub fn pick(&self, client: impl Into<Option<IpAddr>>, avoid: &[u64]) -> Option<Lease> {
        self.pick_for(client, None, avoid)
    }

    /// The same with the key for [`Algo::Hash`].
    pub fn pick_for(&self, client: impl Into<Option<IpAddr>>, key: Option<u64>, avoid: &[u64]) -> Option<Lease> {
        match self.for_any(client.into(), key, avoid, Patience::None) {
            Joined::Has(lease) => Some(lease),
            Joined::Nothing | Joined::Waits(_) => None,
        }
    }

    /// Как [`Picker::pick`], но если все доступные серверы заняты, ждёт в очереди пула, общей для всех
    /// потоков, сколько говорит `stay`. Ожидание отменяется вместе с future.
    pub async fn pick_wait(
        &self,
        client: impl Into<Option<IpAddr>>,
        avoid: &[u64],
        stay: impl Into<Stay>,
    ) -> Result<Lease, PickError> {
        self.pick_wait_keyed(client, None, avoid, stay).await
    }

    /// `prefer-last-server`: the server with this [`number`](Server::number), if the balancer could
    /// choose it as well.
    pub fn pick_again(&self, number: u64, avoid: &[u64]) -> Option<Lease> {
        let servers = self.servers();
        let at = servers.iter().position(|s| s.number() == number && s.usable() && !avoid.contains(&number))?;
        match self.for_one(&Seat::new(&servers, at), Server::usable, Patience::None) {
            Joined::Has(lease) => Some(lease),
            Joined::Nothing | Joined::Waits(_) => None,
        }
    }

    /// The server with this [`number`](Server::number), for a client that has been there: if it is
    /// usable and not in `avoid`, and has room, or fewer than `queue` requests wait for it
    /// (`max-keep-alive-queue`; `None`: any number may).
    pub fn kept_seat(&self, number: u64, avoid: &[u64], queue: Option<u32>) -> Option<Seat> {
        let servers = self.servers();
        let at = servers.iter().position(|s| s.number() == number && s.usable() && !avoid.contains(&number))?;
        let may_wait = queue.is_none_or(|max| servers[at].has_room() || servers[at].queued() < max as usize);
        may_wait.then(|| Seat::new(&servers, at))
    }

    /// The server a request is meant for, if that one [takes](Server::takes_its_own)
    /// such requests or `forced` (`option persist`, `force-persist`), and is not in `avoid`.
    pub fn find(&self, meant: Meant<'_>, avoid: &[u64], forced: bool) -> Option<Seat> {
        let servers = self.servers();
        let at = servers.iter().position(|s| meant.is(s) && !avoid.contains(&s.number()) && (forced || s.takes_its_own()))?;
        Some(Seat::new(&servers, at))
    }

    /// A place on the server of this name for somebody who is there already, if it is still at `addr`: whether
    /// it takes others does not matter.
    pub fn place_at(&self, name: &str, addr: std::net::SocketAddr) -> Option<Lease> {
        let servers = self.servers();
        let at = servers.iter().position(|s| s.name() == name && s.addr().inet() == Some(addr))?;
        match self.for_one(&Seat::new(&servers, at), |_| true, Patience::None) {
            Joined::Has(lease) => Some(lease),
            Joined::Nothing | Joined::Waits(_) => None,
        }
    }

    /// A place on a server which [`Picker::find`] has found. If it has none, waits
    /// for one as `stay` says. `None`: the balancer is to choose, because the server has gone away
    /// meanwhile or as many wait for it as may (`maxqueue`).
    pub async fn wait_for(&self, server: &Seat, forced: bool, stay: impl Into<Stay>) -> Result<Option<Lease>, PickError> {
        self.wait_while(server, if forced { |_| true } else { Server::takes_its_own }, stay.into()).await
    }

    /// The same, as long as the server is one that the request `takes`.
    async fn wait_while(&self, server: &Seat, takes: Takes, Stay { limit, priority }: Stay) -> Result<Option<Lease>, PickError> {
        match self.for_one(server, takes, Patience::Waits(priority)) {
            Joined::Has(lease) => Ok(Some(lease)),
            Joined::Nothing | Joined::Waits(None) => Ok(None),
            Joined::Waits(Some(waiting)) => self.wait(waiting, limit).await,
        }
    }

    /// Как [`Picker::pick_wait`], с ключом запроса для [`Algo::Hash`] (хеш пути, заголовка).
    pub async fn pick_wait_keyed(
        &self,
        client: impl Into<Option<IpAddr>>,
        key: Option<u64>,
        avoid: &[u64],
        stay: impl Into<Stay>,
    ) -> Result<Lease, PickError> {
        let (client, stay) = (client.into(), stay.into());
        if self.pool.hash.affinity != Affinity::MaxConn
            && let Some(key) = self.key_of(client, key)
        {
            return self.wait_for_own(key, avoid, stay).await;
        }
        let got = match self.for_any(client, key, avoid, Patience::Waits(stay.priority)) {
            Joined::Has(lease) => Some(lease),
            Joined::Nothing | Joined::Waits(None) => None,
            Joined::Waits(Some(waiting)) => self.wait(waiting, stay.limit).await?,
        };
        got.ok_or(PickError::NoServer)
    }

    /// What a balancer that hashes goes by; `None` for the others, and for a request without it.
    fn key_of(&self, client: Option<IpAddr>, key: Option<u64>) -> Option<u64> {
        match self.pool.algo {
            Algo::Source => client.map(|ip| client_key(ip.to_canonical())),
            Algo::Hash => key,
            _ => None,
        }
    }

    /// The server that `key` belongs to, for which it waits when that one is full (`hash.affinity`).
    async fn wait_for_own(&self, key: u64, avoid: &[u64], stay: Stay) -> Result<Lease, PickError> {
        // The server may be taken out of service while it is waited for, and then the key belongs to another. The
        // request does not get more time by that.
        let by = uniproxy_rt::now() + stay.limit;
        for _ in 0..=self.servers().len() {
            let seat = self.own_seat(key, avoid)?;
            let left = Stay { limit: by.saturating_duration_since(uniproxy_rt::now()), ..stay };
            if let Some(lease) = self.wait_while(&seat, Server::usable, left).await? {
                return Ok(lease);
            }
            // As many wait for it as may, and with `always` the key does not go to another: to look again gives the same.
            if self.pool.hash.affinity == Affinity::Always && seat.usable() && seat.queue_is_full() {
                break;
            }
        }
        Err(PickError::QueueFull)
    }

    fn own_seat(&self, key: u64, avoid: &[u64]) -> Result<Seat, PickError> {
        let servers = self.servers();
        let (mut elig, mut tier) = (self.eligible.borrow_mut(), self.tier.borrow_mut());
        match self.snapshot(&servers, &mut tier, &mut elig, avoid, self.pool.hash.affinity) {
            Snap::Some => {}
            Snap::Full => return Err(PickError::QueueFull),
            Snap::None => return Err(PickError::NoServer),
        }
        let at = self.pick_keyed(&servers, &elig, &tier, key).ok_or(PickError::NoServer)?;
        Ok(Seat::new(&servers, at))
    }

    /// Waits until the line has a place for this request, or none any more (`None`).
    async fn wait(&self, waiting: Waiting<'_>, limit: Duration) -> Result<Option<Lease>, PickError> {
        let given = uniproxy_rt::timeout(limit, waiting.place()).await.map_err(|_| PickError::QueueTimeout)?;
        Ok(given.map(|(server, held)| {
            let servers = self.servers();
            let seat = match servers.iter().position(|s| Arc::ptr_eq(s, &server)) {
                Some(at) => Seat::new(&servers, at),
                None => Seat::alone(&server), // it is being taken out of the pool
            };
            Lease::of(seat, held)
        }))
    }

    /// A place on any server, for one who is new.
    fn for_any(&self, client: Option<IpAddr>, key: Option<u64>, avoid: &[u64], patience: Patience) -> Joined<'_> {
        if self.pool.queued_for_any() == 0 {
            match self.attempt(client, key, avoid) {
                Attempt::Got(lease) if lease.server().queued() == 0 => return Joined::Has(self.has(lease)),
                // Somebody waits for this server and no other: the place is for him.
                Attempt::Got(lease) => drop(lease),
                Attempt::None => return Joined::Nothing,
                Attempt::Full => {}
            }
        }
        self.pool.join_any(avoid, patience, || self.attempt(client, key, avoid))
    }

    /// A place on the server of `seat`, for one who is new, if that is one that it `takes`.
    fn for_one(&self, seat: &Seat, takes: Takes, patience: Patience) -> Joined<'_> {
        if seat.is_gone() || !takes(seat) {
            return Joined::Nothing;
        }
        if self.pool.queued_for_any() == 0
            && seat.queued() == 0
            && let Some(lease) = Lease::try_new(seat.clone())
        {
            return Joined::Has(self.has(lease));
        }
        self.pool.join_one(seat, takes, patience)
    }

    /// One place more is held.
    fn has(&self, lease: Lease) -> Lease {
        if lease.is_counted() {
            self.pool.offer_more();
        }
        lease
    }

    fn attempt(&self, client: Option<IpAddr>, key: Option<u64>, avoid: &[u64]) -> Attempt {
        let servers = self.servers();
        // A slot can be taken by another thread between the check and the CAS; re-pick then.
        for _ in 0..=servers.len() {
            let mut elig = self.eligible.borrow_mut();
            let mut tier = self.tier.borrow_mut();
            match self.snapshot(&servers, &mut tier, &mut elig, avoid, Affinity::MaxConn) {
                Snap::Some => {}
                Snap::Full => return Attempt::Full,
                Snap::None => return Attempt::None,
            }
            let elig: &[bool] = &elig;
            let Some(idx) = (match self.pool.algo {
                Algo::RoundRobin => self.pick_round_robin(&servers, &tier, elig),
                Algo::LeastConn => self.pick_least_conn(&servers, elig),
                Algo::Random => self.pick_random(&servers, elig),
                Algo::RandomDraws(n) => self.pick_random_draws(&servers, elig, n),
                Algo::First => elig.iter().position(|&e| e),
                Algo::Source | Algo::Hash => match self.key_of(client, key) {
                    Some(k) => self.pick_keyed(&servers, elig, &tier, k),
                    None => self.pick_round_robin(&servers, &tier, elig),
                },
            }) else {
                return Attempt::None;
            };
            if let Some(l) = Lease::try_new(Seat::new(&servers, idx)) {
                return Attempt::Got(l);
            }
        }
        Attempt::Full
    }

    /// The `hash-balance-factor` in use: only the hashing balancers, and not map-based.
    fn bounded_factor(&self) -> Option<u32> {
        let h = self.pool.hash;
        if !matches!(self.pool.algo, Algo::Source | Algo::Hash) || h.method == HashMethod::MapBased {
            return None;
        }
        h.balance_factor.filter(|&f| f > 0).map(|f| f.max(100))
    }

    /// Fills `tier` with the up servers of the tier in use and `elig` with those of
    /// them not in `avoid`. Primaries are used while at least one up primary is not
    /// avoided; otherwise backups (so a retry after every primary refused still gets a
    /// chance). Returns whether anything is eligible.
    ///
    /// Servers at `max_connections` stay in the tier but are not eligible; when every
    /// usable server of the tier is full the result is `Full` (queue, as HAProxy does,
    /// rather than spill over to backups). With another `affinity` than that a server that is full
    /// can be waited for, and is eligible as long as that is so.
    fn snapshot(&self, servers: &[Arc<Server>], tier: &mut [bool], elig: &mut [bool], avoid: &[u64], affinity: Affinity) -> Snap {
        let takes = |s: &Server| match affinity {
            Affinity::MaxConn => s.has_room(),
            Affinity::Always => true,
            Affinity::MaxQueue => s.has_room() || !s.queue_is_full(),
        };
        let avoided = |s: &Server| !avoid.is_empty() && avoid.contains(&s.number());
        // Without allbackups only the first usable backup server is in the backup tier.
        let first_backup = if self.pool.allbackups { None } else { servers.iter().position(|s| s.backup && s.usable()) };
        for backup in [false, true] {
            let mut usable = false;
            for (i, ((t, e), s)) in tier.iter_mut().zip(elig.iter_mut()).zip(servers).enumerate() {
                let in_tier = if backup && !self.pool.allbackups { Some(i) == first_backup } else { s.backup == backup };
                *t = in_tier && s.usable();
                let ok = *t && !avoided(s);
                usable |= ok;
                *e = ok && takes(s);
            }
            if let Some(factor) = self.bounded_factor() {
                bound(servers, tier, elig, factor);
                // The bound chooses among servers. When those within it are ruled out (this
                // request was refused there), the others are better than waiting.
                if !elig.contains(&true) {
                    for (i, (e, s)) in elig.iter_mut().zip(servers).enumerate() {
                        *e = tier[i] && !avoided(s) && takes(s);
                    }
                }
            }
            if elig.iter().any(|&e| e) {
                return Snap::Some;
            }
            if usable {
                return Snap::Full;
            }
        }
        Snap::None
    }
}
