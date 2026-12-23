//! The per-thread picker: eligibility snapshot, retries, queueing.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use super::Algo;
use super::hashed::{HashMethod, Table, bound};
use super::keys::{client_key, mix64};
use super::lease::Lease;
use super::pool::Pool;
use super::queue::{WaitQueue, Waiting};
use super::server::Server;
use super::strategy::RrState;

/// Почему не удалось получить сервер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickError {
    /// Нет ни одного доступного (`up`, не в `avoid`) сервера.
    NoServer,
    /// Все доступные серверы заняты до `max_connections`, а очередь истекла.
    QueueTimeout,
}

/// What says which server a request is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meant<'a> {
    /// `use-server`.
    Index(usize),
    /// The value of a persistence cookie.
    Cookie(&'a [u8]),
    /// What a stick table keeps ([`Server::stick_id`]).
    Stick(i32),
}

impl Meant<'_> {
    fn is(self, index: usize, server: &Server) -> bool {
        match self {
            Meant::Index(i) => i == index,
            Meant::Cookie(value) => !value.is_empty() && server.cookie.as_deref() == Some(value),
            Meant::Stick(id) => server.stick_id() == id,
        }
    }
}

/// Результат одной попытки выбора.
enum Attempt {
    Got(Lease),
    /// Доступные серверы есть, но все заняты.
    Full,
    None,
}

/// Выборщик одного потока. Не `Send`: состояние алгоритма принадлежит потоку.
pub struct Picker {
    pub(super) pool: Arc<Pool>,
    pub(super) thread_index: usize,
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
    /// Hash table for `map-based` and `consistent`, kept per picker.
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
        let n = pool.servers.len();
        Picker {
            thread_index,
            eligible: RefCell::new(vec![false; n]),
            tier: RefCell::new(vec![false; n]),
            rr: RefCell::new(RrState {
                mask: vec![false; n],
                current: vec![0; n],
            }),
            lc_next: Cell::new(thread_index % n.max(1)),
            rng: Cell::new(mix64(thread_index as u64 ^ RNG_SALT) | 1),
            table: RefCell::new(Table::new()),
            pool,
            _not_send: PhantomData,
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Выбирает сервер для клиента `client`. Серверы из `avoid` (индексы в пуле)
    /// пропускаются: так вызывающий код повторяет попытку на другом бэкенде.
    ///
    /// Допустимы только `up` серверы. Backup-серверы берутся, только если ни один
    /// основной сейчас не `up`. Если допустимых нет, возвращает `None`.
    ///
    /// Серверы, занятые до `max_connections`, пропускаются; если заняты все, тоже `None`
    /// (ждать места — [`Picker::pick_wait`]).
    /// Without an address (a client of a unix socket) [`Algo::Source`] takes the servers in turn.
    pub fn pick(&self, client: impl Into<Option<IpAddr>>, avoid: &[usize]) -> Option<Lease> {
        match self.attempt(client.into(), None, avoid) {
            Attempt::Got(l) => Some(l),
            Attempt::Full | Attempt::None => None,
        }
    }

    /// Как [`Picker::pick`], но если все доступные серверы заняты, ждёт в общей FIFO-очереди
    /// пула до `queue_timeout`. Ожидание отменяется вместе с future.
    pub async fn pick_wait(
        &self,
        client: impl Into<Option<IpAddr>>,
        avoid: &[usize],
        queue_timeout: Duration,
    ) -> Result<Lease, PickError> {
        self.pick_wait_keyed(client, None, avoid, queue_timeout).await
    }

    /// How many times this picker rebuilt its hash table (`map-based`, `consistent`). Tests use it
    /// to check that a table is not rebuilt when nothing changed.
    pub fn table_rebuilds(&self) -> usize {
        self.table.borrow().rebuilds()
    }

    /// `prefer-last-server`: the server at `index`, if the balancer could choose it as well.
    pub fn pick_again(&self, index: usize, avoid: &[usize]) -> Option<Lease> {
        let s = self.pool.servers.get(index).filter(|s| s.usable() && !avoid.contains(&index))?;
        Lease::try_new(Arc::clone(s), index)
    }

    /// The index of the server a request is meant for, if that one [takes](Server::takes_its_own)
    /// such requests or `forced` (`option persist`, `force-persist`), and is not in `avoid`.
    pub fn find(&self, meant: Meant<'_>, avoid: &[usize], forced: bool) -> Option<usize> {
        let mut servers = self.pool.servers.iter().enumerate();
        servers.position(|(i, s)| meant.is(i, s) && !avoid.contains(&i) && (forced || s.takes_its_own()))
    }

    /// A place on the server at `index`, which [`Picker::find`] has found. If it has none, waits
    /// for one up to `limit`. `None`: the balancer is to choose, because the server has gone away
    /// meanwhile or as many wait for it as may (`maxqueue`).
    pub async fn wait_for(&self, index: usize, forced: bool, limit: Duration) -> Result<Option<Lease>, PickError> {
        let server = &self.pool.servers[index];
        let attempt = || match forced || server.takes_its_own() {
            true => Lease::try_new(Arc::clone(server), index).map(Some),
            false => Some(None),
        };
        if let Some(answer) = attempt() {
            return Ok(answer);
        }
        if server.queue_is_full() {
            return Ok(None);
        }
        self.wait_in(&server.own_queue, limit, attempt).await
    }

    /// Как [`Picker::pick_wait`], с ключом запроса для [`Algo::Hash`] (хеш пути, заголовка).
    pub async fn pick_wait_keyed(
        &self,
        client: impl Into<Option<IpAddr>>,
        key: Option<u64>,
        avoid: &[usize],
        limit: Duration,
    ) -> Result<Lease, PickError> {
        let client = client.into();
        let attempt = || match self.attempt(client, key, avoid) {
            Attempt::Got(l) => Some(Ok(l)),
            Attempt::None => Some(Err(PickError::NoServer)),
            Attempt::Full => None,
        };
        match attempt() {
            Some(answer) => answer,
            None => self.wait_in(&self.pool.queue, limit, attempt).await?,
        }
    }

    /// Repeats `attempt` whenever `queue` wakes this request, until there is an answer.
    async fn wait_in<T>(&self, queue: &WaitQueue, limit: Duration, mut attempt: impl FnMut() -> Option<T>) -> Result<T, PickError> {
        let waiting = Waiting::new(&self.pool, queue);
        let answer = std::future::poll_fn(|cx| {
            waiting.register(cx.waker());
            attempt().map_or(Poll::Pending, Poll::Ready)
        });
        uniproxy_rt::timeout(limit, answer).await.map_err(|_| PickError::QueueTimeout)
    }

    fn attempt(&self, client: Option<IpAddr>, key: Option<u64>, avoid: &[usize]) -> Attempt {
        // A slot can be taken by another thread between the check and the CAS; re-pick then.
        for _ in 0..=self.pool.servers.len() {
            let mut elig = self.eligible.borrow_mut();
            let mut tier = self.tier.borrow_mut();
            match self.snapshot(&mut tier, &mut elig, avoid) {
                Snap::Some => {}
                Snap::Full => return Attempt::Full,
                Snap::None => return Attempt::None,
            }
            let elig: &[bool] = &elig;
            let Some(idx) = (match self.pool.algo {
                Algo::RoundRobin => self.pick_round_robin(&tier, elig),
                Algo::LeastConn => self.pick_least_conn(elig),
                Algo::Random => self.pick_random(elig),
                Algo::RandomDraws(n) => self.pick_random_draws(elig, n),
                Algo::First => elig.iter().position(|&e| e),
                algo @ (Algo::Source | Algo::Hash) => {
                    match if algo == Algo::Source { client.map(client_key) } else { key } {
                        Some(k) => self.pick_keyed(elig, &tier, k),
                        None => self.pick_round_robin(&tier, elig),
                    }
                }
            }) else {
                return Attempt::None;
            };
            if let Some(l) = Lease::try_new(Arc::clone(&self.pool.servers[idx]), idx) {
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
    /// rather than spill over to backups).
    fn snapshot(&self, tier: &mut [bool], elig: &mut [bool], avoid: &[usize]) -> Snap {
        let servers = &self.pool.servers;
        // Without allbackups only the first usable backup server is in the backup tier.
        let first_backup = if self.pool.allbackups { None } else { servers.iter().position(|s| s.backup && s.usable()) };
        for backup in [false, true] {
            let mut usable = false;
            for (i, ((t, e), s)) in tier.iter_mut().zip(elig.iter_mut()).zip(servers).enumerate() {
                let in_tier = if backup && !self.pool.allbackups { Some(i) == first_backup } else { s.backup == backup };
                *t = in_tier && s.usable();
                let ok = *t && !avoid.contains(&i);
                usable |= ok;
                *e = ok && s.has_room();
            }
            if let Some(factor) = self.bounded_factor() {
                bound(servers, tier, elig, factor);
                // The bound chooses among servers. When those within it are ruled out (this
                // request was refused there), the others are better than waiting.
                if !elig.contains(&true) {
                    for (i, (e, s)) in elig.iter_mut().zip(servers).enumerate() {
                        *e = tier[i] && !avoid.contains(&i) && s.has_room();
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
