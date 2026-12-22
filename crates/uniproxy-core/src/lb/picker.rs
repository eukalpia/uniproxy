//! The per-thread picker: eligibility snapshot, retries, queueing.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::Poll;
use std::time::Duration;

use super::Algo;
use super::hashed::{HashMethod, Table, bound};
use super::keys::{client_key, mix64};
use super::lease::Lease;
use super::pool::Pool;
use super::queue::QueueGuard;
use super::server::AdminState;
use super::strategy::RrState;

/// Почему не удалось получить сервер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickError {
    /// Нет ни одного доступного (`up`, не в `avoid`) сервера.
    NoServer,
    /// Все доступные серверы заняты до `max_connections`, а очередь истекла.
    QueueTimeout,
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

    /// Выбирает сервер для клиента `client`. Серверы из `avoid` (индексы в пуле)
    /// пропускаются: так вызывающий код повторяет попытку на другом бэкенде.
    ///
    /// Допустимы только `up` серверы. Backup-серверы берутся, только если ни один
    /// основной сейчас не `up`. Если допустимых нет, возвращает `None`.
    ///
    /// Серверы, занятые до `max_connections`, пропускаются; если заняты все, тоже `None`
    /// (ждать места — [`Picker::pick_wait`]).
    pub fn pick(&self, client: IpAddr, avoid: &[usize]) -> Option<Lease> {
        match self.attempt(client, None, avoid) {
            Attempt::Got(l) => Some(l),
            Attempt::Full | Attempt::None => None,
        }
    }

    /// Как [`Picker::pick`], но если все доступные серверы заняты, ждёт в общей FIFO-очереди
    /// пула до `queue_timeout`. Ожидание отменяется вместе с future.
    pub async fn pick_wait(&self, client: IpAddr, avoid: &[usize], queue_timeout: Duration) -> Result<Lease, PickError> {
        self.pick_wait_keyed(client, None, avoid, queue_timeout).await
    }

    /// How many times this picker rebuilt its hash table (`map-based`, `consistent`). Tests use it
    /// to check that a table is not rebuilt when nothing changed.
    pub fn table_rebuilds(&self) -> usize {
        self.table.borrow().rebuilds()
    }

    /// `use-server`: the server at `index`, if it can take the request now: up, not in
    /// maintenance, weight above zero, not in `avoid`, and with a free slot. A draining server
    /// still takes it, as in HAProxy.
    pub fn pick_server(&self, index: usize, avoid: &[usize]) -> Option<Lease> {
        let s = self.pool.servers.get(index)?;
        if avoid.contains(&index) || !(s.is_up() && s.admin_state() != AdminState::Maint && s.weight() > 0) {
            return None;
        }
        Lease::try_new(Arc::clone(s), index)
    }

    /// Persistence: the server whose cookie value is `id`, if it can take the request.
    ///
    /// As in HAProxy (`stream.c`), a server in DOWN or maintenance does not get its cookie's
    /// clients, unless `forced` (`option persist`). A DRAIN server still does: draining only
    /// stops new load-balanced traffic. Weight 0 takes no traffic at all. Servers in `avoid`
    /// are never chosen. `None` means the cookie is ignored and the normal balancer picks.
    pub fn pick_by_cookie(&self, id: &[u8], avoid: &[usize], forced: bool) -> Option<Lease> {
        if id.is_empty() {
            return None;
        }
        for (i, s) in self.pool.servers.iter().enumerate() {
            if s.cookie.as_deref() != Some(id) || avoid.contains(&i) {
                continue;
            }
            let ok = forced || (s.is_up() && s.admin_state() != AdminState::Maint && s.weight() > 0);
            if !ok {
                continue;
            }
            if let Some(l) = Lease::try_new(Arc::clone(s), i) {
                return Some(l);
            }
        }
        None
    }

    /// Как [`Picker::pick_wait`], с ключом запроса для [`Algo::Hash`] (хеш пути, заголовка).
    pub async fn pick_wait_keyed(
        &self,
        client: IpAddr,
        key: Option<u64>,
        avoid: &[usize],
        queue_timeout: Duration,
    ) -> Result<Lease, PickError> {
        match self.attempt(client, key, avoid) {
            Attempt::Got(l) => return Ok(l),
            Attempt::None => return Err(PickError::NoServer),
            Attempt::Full => {}
        }
        let queue = &self.pool.queue;
        let id = queue.next_id.fetch_add(1, Relaxed);
        let guard = QueueGuard { queue, id };
        let wait = std::future::poll_fn(|cx| {
            // Register first, then re-check: a release between the two cannot be missed.
            queue.register(id, cx.waker(), false);
            match self.attempt(client, key, avoid) {
                Attempt::Got(l) => Poll::Ready(Ok(l)),
                Attempt::None => Poll::Ready(Err(PickError::NoServer)),
                Attempt::Full => Poll::Pending,
            }
        });
        let r = match uniproxy_rt::timeout(queue_timeout, wait).await {
            Ok(r) => r,
            Err(_) => Err(PickError::QueueTimeout),
        };
        drop(guard);
        r
    }

    fn attempt(&self, client: IpAddr, key: Option<u64>, avoid: &[usize]) -> Attempt {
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
                Algo::Source => self.pick_keyed(elig, &tier, client_key(client)),
                Algo::First => elig.iter().position(|&e| e),
                Algo::Hash => match key {
                    Some(k) => self.pick_keyed(elig, &tier, k),
                    None => self.pick_round_robin(&tier, elig),
                },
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
