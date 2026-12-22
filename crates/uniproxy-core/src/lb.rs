//! Пул серверов и алгоритмы балансировки (этап 1, задача 4).
//!
//! Общее состояние (`Pool`, `Server`) лежит в `Arc` и доступно всем потокам:
//! атомики `active` и `up`, без блокировок. Состояние алгоритма (текущие веса
//! smooth-WRR, курсор, генератор случайных чисел) живёт в `Picker`, у каждого
//! потока свой. Подробности и обоснование — в `docs/learn/07-load-balancing.md`.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use uniproxy_config::model::Balance;

/// Алгоритм выбора сервера.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// Smooth weighted round-robin, состояние на поток.
    RoundRobin,
    /// Минимум `active / weight`, ничья — по кругу на поток.
    LeastConn,
    /// Взвешенный случайный выбор, генератор на поток.
    Random,
    /// Наименее загруженный из N случайных серверов (`random draws N`).
    RandomDraws(u32),
    /// Взвешенное rendezvous (HRW) хеширование по IP клиента.
    Source,
    /// Первый доступный сервер в порядке конфига.
    First,
    /// Взвешенное HRW по ключу запроса, который даёт вызывающий (`uri`, `header:<имя>`).
    /// Без ключа — round-robin, как в HAProxy.
    Hash,
}

/// Алгоритм из конфига, который этот модуль пока не умеет (`uri`, `header:<имя>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedBalance(pub &'static str);

/// `From` здесь не подходит: `Uri` и `Header` не имеют аналога, а orphan-правила
/// не позволяют вернуть `Option<Algo>` из `From`. Поэтому `TryFrom`.
impl TryFrom<&Balance> for Algo {
    type Error = UnsupportedBalance;

    fn try_from(balance: &Balance) -> Result<Self, Self::Error> {
        match balance {
            Balance::RoundRobin => Ok(Algo::RoundRobin),
            Balance::LeastConn => Ok(Algo::LeastConn),
            Balance::Random => Ok(Algo::Random),
            Balance::RandomDraws(n) => Ok(Algo::RandomDraws(*n)),
            Balance::Source => Ok(Algo::Source),
            Balance::First => Ok(Algo::First),
            Balance::Uri(_) | Balance::Header(_) | Balance::HeaderDomain(_) | Balance::UrlParam(_) => Ok(Algo::Hash),
        }
    }
}

/// Сервер бэкенда. Вес и флаг backup неизменны; `active` и `up` меняются из разных потоков.
pub struct Server {
    pub addr: SocketAddr,
    /// Вес из конфига (HAProxy initial weight). Текущий — [`Server::weight`].
    pub initial_weight: u16,
    pub backup: bool,
    /// Текущий вес; 0 — сервер не получает новых запросов (runtime API `set weight`).
    weight: AtomicU16,
    /// Лимит одновременных соединений (HAProxy `maxconn`); 0 — без лимита.
    max_connections: AtomicU32,
    /// [`AdminState`] как u8.
    admin: AtomicU8,
    /// Активные проверки включены (runtime API `disable health`).
    checks: AtomicBool,
    /// HAProxy `slowstart`, мс; 0 — нет. После возврата в строй вес растёт от ~0 до полного.
    slowstart_ms: u32,
    /// Когда сервер последний раз стал UP (мс от `slow_epoch`); `u64::MAX` — не в разгоне.
    up_at_ms: AtomicU64,
    /// TLS к серверу (HAProxy `ssl`); `None` — обычный TCP.
    pub tls: Option<crate::upstream::ServerTls>,
    active: AtomicU32,
    /// Состояние по активным и пассивным проверкам.
    up: AtomicBool,
    /// Агент сервера ответил `down`, `fail` или `stopped` (HAProxy `agent-check`).
    agent_down: AtomicBool,
    /// Очередь пула: освобождённое место будит ожидающего.
    queue: Arc<WaitQueue>,
    /// Hash of `addr`: Source hashing keys on the address, so reordering or adding
    /// servers in the config does not move unrelated clients.
    key: u64,
    /// Passive health counters (observe / error-limit / on-error), see [`crate::passive`].
    passive: crate::passive::Passive,
    /// Persistence cookie value that names this server (HAProxy `cookie <value>`); `None`
    /// when the route has no cookie persistence.
    cookie: Option<Box<[u8]>>,
    /// `minconn`: the lowest dynamic limit (0: static `max_connections`).
    minconn: u32,
    /// `fullconn` of the pool (0: none). The dynamic limit ramps from `minconn` to
    /// `max_connections` as the pool's connections go from 0 to `fullconn`.
    fullconn: u32,
    /// Connections held on all servers of this pool (for the dynamic limit).
    beconn: Arc<AtomicU32>,
}

/// Административное состояние сервера (HAProxy `set server ... state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    /// Получает трафик.
    Ready,
    /// Новых запросов нет, начатые доживают.
    Drain,
    /// Обслуживание: трафика нет, проверки не идут.
    Maint,
}

impl Server {
    /// Текущий вес.
    pub fn weight(&self) -> u16 {
        self.weight.load(Relaxed)
    }

    /// Меняет текущий вес (0..=256).
    pub fn set_weight(&self, w: u16) {
        self.weight.store(w.min(256), Relaxed);
        if w > 0 {
            self.queue.wake_all();
        }
    }

    pub fn max_connections(&self) -> u32 {
        self.max_connections.load(Relaxed)
    }

    /// Persistence cookie value that names this server, if the route has cookie persistence.
    pub fn cookie_id(&self) -> Option<&[u8]> {
        self.cookie.as_deref()
    }

    /// Меняет лимит соединений; 0 — без лимита. Освободившиеся места будят очередь.
    pub fn set_max_connections(&self, n: u32) {
        self.max_connections.store(n, Relaxed);
        self.queue.wake_all();
    }

    pub fn admin_state(&self) -> AdminState {
        match self.admin.load(Relaxed) {
            1 => AdminState::Drain,
            2 => AdminState::Maint,
            _ => AdminState::Ready,
        }
    }

    pub fn set_admin_state(&self, st: AdminState) {
        self.admin.store(
            match st {
                AdminState::Ready => 0,
                AdminState::Drain => 1,
                AdminState::Maint => 2,
            },
            Relaxed,
        );
        if st == AdminState::Ready {
            self.queue.wake_all();
        }
    }

    /// Пассивные счётчики ошибок (observe, error-limit, on-error).
    pub fn passive(&self) -> &crate::passive::Passive {
        &self.passive
    }

    /// Активные проверки включены (и сервер не в обслуживании).
    pub fn checks_enabled(&self) -> bool {
        self.checks.load(Relaxed) && self.admin_state() != AdminState::Maint
    }

    pub fn set_checks_enabled(&self, on: bool) {
        self.checks.store(on, Relaxed);
    }

    /// Может получать новые запросы: жив, в состоянии ready и с ненулевым весом.
    pub fn usable(&self) -> bool {
        self.is_up() && self.admin.load(Relaxed) == 0 && self.weight() > 0
    }

    /// Число соединений, которые сейчас держат `Lease` на этом сервере.
    pub fn active(&self) -> u32 {
        self.active.load(Relaxed)
    }

    /// Жив: и проверки проходят, и агент (если он есть) не против.
    pub fn is_up(&self) -> bool {
        self.up.load(Relaxed) && !self.agent_down.load(Relaxed)
    }

    /// Итог проверок здоровья.
    pub fn set_up(&self, up: bool) {
        let was = self.is_up();
        self.up.store(up, Relaxed);
        self.came_up(was);
    }

    /// Ответ агента: `up` или `down`.
    pub fn set_agent_up(&self, up: bool) {
        let was = self.is_up();
        self.agent_down.store(!up, Relaxed);
        self.came_up(was);
    }

    /// После изменения состояния; `was` — был ли сервер жив до него.
    fn came_up(&self, was: bool) {
        if !self.is_up() {
            return;
        }
        if !was && self.slowstart_ms > 0 {
            self.up_at_ms.store(slow_now_ms(), Relaxed);
        }
        self.queue.wake_all(); // new capacity: let queued requests re-pick
    }

    /// Вес для выбора: текущий вес, во время `slowstart` — его доля (не меньше 1), как в
    /// HAProxy, где вес растёт линейно от момента возврата в строй.
    pub fn effective_weight(&self) -> u16 {
        let w = self.weight();
        if self.slowstart_ms == 0 || w == 0 {
            return w;
        }
        let since = self.up_at_ms.load(Relaxed);
        if since == u64::MAX {
            return w;
        }
        let elapsed = slow_now_ms().saturating_sub(since);
        if elapsed >= u64::from(self.slowstart_ms) {
            self.up_at_ms.store(u64::MAX, Relaxed);
            return w;
        }
        ((u64::from(w) * elapsed / u64::from(self.slowstart_ms)) as u16).max(1)
    }

    /// The connection limit now: `max_connections`, or with `minconn` and `fullconn` a limit
    /// that follows the pool's load (HAProxy `srv_dynamic_maxconn`).
    fn limit(&self) -> u32 {
        let max = self.max_connections();
        if self.minconn == 0 || self.fullconn == 0 || max == 0 || self.minconn >= max {
            return max;
        }
        let load = self.beconn.load(Relaxed);
        if load >= self.fullconn {
            return max;
        }
        let ramp = u64::from(load) * u64::from(max) / u64::from(self.fullconn);
        ramp.max(u64::from(self.minconn)).min(u64::from(max)) as u32
    }

    fn has_room(&self) -> bool {
        let max = self.limit();
        max == 0 || self.active.load(Relaxed) < max
    }

    /// Takes one slot, never above the limit even under races between threads.
    fn try_take(&self) -> bool {
        let max = self.limit();
        if max == 0 {
            self.active.fetch_add(1, Relaxed);
            return true;
        }
        let mut cur = self.active.load(Relaxed);
        loop {
            if cur >= max {
                return false;
            }
            match self.active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Relaxed) {
                Ok(_) => return true,
                Err(now) => cur = now,
            }
        }
    }
}

/// Monotonic milliseconds for `slowstart` (the runtime's cached clock when inside one).
fn slow_now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let epoch = *EPOCH.get_or_init(std::time::Instant::now);
    let now = uniproxy_rt::try_now().unwrap_or_else(std::time::Instant::now);
    now.saturating_duration_since(epoch).as_millis() as u64
}

/// Опции пула (HTTP-маршрута): `allbackups` и `fullconn` (см. [`Pool::with_options`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    /// Резервные серверы: все, а не только первый доступный (HAProxy `allbackups`).
    pub allbackups: bool,
    /// Число соединений, при котором `minconn` серверов достигает `max_connections`.
    pub fullconn: Option<u32>,
}

impl Default for PoolOptions {
    fn default() -> Self {
        PoolOptions { allbackups: true, fullconn: None }
    }
}

/// Описание сервера для [`Pool::with_limits`].
#[derive(Debug, Clone)]
pub struct ServerSpec {
    pub addr: SocketAddr,
    pub weight: u16,
    pub backup: bool,
    /// `None` — без лимита.
    pub max_connections: Option<u32>,
    /// TLS к серверу; `None` — обычный TCP.
    pub tls: Option<crate::upstream::ServerTls>,
    /// HAProxy `slowstart`; `None` — нет.
    pub slowstart: Option<Duration>,
    /// Значение persistence-cookie, которое называет этот сервер; `None` — нет.
    pub cookie: Option<String>,
    /// `minconn`; `None` — лимит статический.
    pub minconn: Option<u32>,
}

/// Почему не удалось получить сервер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickError {
    /// Нет ни одного доступного (`up`, не в `avoid`) сервера.
    NoServer,
    /// Все доступные серверы заняты до `max_connections`, а очередь истекла.
    QueueTimeout,
}

/// FIFO очередь запросов, ждущих места на серверах одного пула (HAProxy backend queue).
/// Общая для всех потоков; пока она пуста, освобождение `Lease` стоит одну атомарную загрузку.
#[derive(Default)]
struct WaitQueue {
    len: AtomicUsize,
    next_id: AtomicU64,
    waiters: Mutex<VecDeque<(u64, Waker)>>,
}

impl WaitQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<(u64, Waker)>> {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Registers or refreshes waiter `id`. `front` keeps a woken waiter's place in line.
    fn register(&self, id: u64, waker: &Waker, front: bool) {
        let mut q = self.lock();
        if let Some(slot) = q.iter_mut().find(|(i, _)| *i == id) {
            slot.1.clone_from(waker);
            return;
        }
        if front {
            q.push_front((id, waker.clone()));
        } else {
            q.push_back((id, waker.clone()));
        }
        self.len.store(q.len(), Ordering::Release);
    }

    /// Removes waiter `id`; returns whether it was still queued.
    fn remove(&self, id: u64) -> bool {
        let mut q = self.lock();
        let before = q.len();
        q.retain(|(i, _)| *i != id);
        self.len.store(q.len(), Ordering::Release);
        q.len() != before
    }

    fn wake_one(&self) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let w = {
            let mut q = self.lock();
            let w = q.pop_front();
            self.len.store(q.len(), Ordering::Release);
            w
        };
        if let Some((_, w)) = w {
            w.wake();
        }
    }

    fn wake_all(&self) {
        if self.len.load(Ordering::Acquire) == 0 {
            return;
        }
        let all: Vec<_> = {
            let mut q = self.lock();
            self.len.store(0, Ordering::Release);
            q.drain(..).collect()
        };
        for (_, w) in all {
            w.wake();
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

/// Пул серверов одного бэкенда. Разделяется через `Arc`, без блокировок на пути выбора.
pub struct Pool {
    servers: Vec<Arc<Server>>,
    algo: Algo,
    queue: Arc<WaitQueue>,
    /// All backup servers are used, not only the first usable one.
    allbackups: bool,
}

impl Pool {
    /// Создаёт пул. Каждый сервер стартует `up`.
    ///
    /// # Panics
    /// Если вес сервера равен 0. Конфиг гарантирует диапазон 1..=256.
    pub fn new(servers: Vec<(SocketAddr, u16, bool)>, balance: Algo) -> Arc<Pool> {
        let specs = servers
            .into_iter()
            .map(|(addr, weight, backup)| ServerSpec {
                addr,
                weight,
                backup,
                max_connections: None,
                tls: None,
                slowstart: None,
                cookie: None,
                minconn: None,
            })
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
                    initial_weight: sp.weight,
                    weight: AtomicU16::new(sp.weight),
                    backup: sp.backup,
                    max_connections: AtomicU32::new(sp.max_connections.unwrap_or(0)),
                    admin: AtomicU8::new(0),
                    checks: AtomicBool::new(true),
                    slowstart_ms: sp.slowstart.map_or(0, |d| d.as_millis().min(u32::MAX as u128) as u32),
                    up_at_ms: AtomicU64::new(u64::MAX),
                    tls: sp.tls,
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
        Arc::new(Pool { servers, algo: balance, queue, allbackups: opts.allbackups })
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

/// Занятый сервер. Пока `Lease` жив, `active` сервера на единицу больше.
pub struct Lease {
    server: Arc<Server>,
    index: usize,
}

impl Lease {
    fn try_new(server: Arc<Server>, index: usize) -> Option<Lease> {
        // `then`, not `then_some`: a Lease built eagerly and dropped on refusal would release
        // a slot it never took (found by the cross-thread queue test under load).
        if server.try_take() {
            server.beconn.fetch_add(1, Ordering::AcqRel);
            Some(Lease { server, index })
        } else {
            None
        }
    }

    pub fn server(&self) -> &Arc<Server> {
        &self.server
    }

    /// Индекс сервера в пуле (порядок из конфига).
    pub fn index(&self) -> usize {
        self.index
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let prev = self.server.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "lease released on a server with no active connections");
        self.server.beconn.fetch_sub(1, Ordering::AcqRel);
        if self.server.max_connections() != 0 {
            self.server.queue.wake_one();
        }
    }
}

/// Состояние smooth-WRR одного потока.
struct RrState {
    /// Допустимость на момент последнего выбора. Если набор меняется, состояние сбрасывается.
    mask: Vec<bool>,
    /// Текущие веса smooth-WRR по индексам серверов.
    current: Vec<i64>,
}

/// Выборщик одного потока. Не `Send`: состояние алгоритма принадлежит потоку.
pub struct Picker {
    pool: Arc<Pool>,
    thread_index: usize,
    /// Снимок допустимости серверов на один выбор. Один проход по `up` на весь выбор,
    /// чтобы все шаги алгоритма видели одно и то же.
    eligible: RefCell<Vec<bool>>,
    /// Up servers of the tier in use, ignoring the avoid list.
    tier: RefCell<Vec<bool>>,
    rr: RefCell<RrState>,
    /// С какого сервера начинается поиск ничьей в least-conn.
    lc_next: Cell<usize>,
    /// Состояние xorshift64 для `Random`. Никогда не ноль.
    rng: Cell<u64>,
    _not_send: PhantomData<Rc<()>>,
}

enum Snap {
    Some,
    Full,
    None,
}

/// Leaves the queue when a waiting `pick_wait` completes or is dropped. If this waiter had
/// already been woken (popped) but did not take the slot, the wake-up is passed on.
struct QueueGuard<'a> {
    queue: &'a WaitQueue,
    id: u64,
}

impl Drop for QueueGuard<'_> {
    fn drop(&mut self) {
        if !self.queue.remove(self.id) {
            self.queue.wake_one();
        }
    }
}

const RNG_SALT: u64 = 0x5851_f42d_4c95_7f2d;
const CLIENT_TAG_V4: u64 = 0x0000_0004_0000_0004;
const CLIENT_TAG_V6: u64 = 0x0000_0006_0000_0006;

impl Picker {
    fn new(pool: Arc<Pool>, thread_index: usize) -> Picker {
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
                Algo::Source => self.pick_hrw(elig, client_key(client)),
                Algo::First => elig.iter().position(|&e| e),
                Algo::Hash => match key {
                    Some(k) => self.pick_hrw(elig, k),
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
            let (mut any, mut usable) = (false, false);
            for (i, ((t, e), s)) in tier.iter_mut().zip(elig.iter_mut()).zip(servers).enumerate() {
                let in_tier = if backup && !self.pool.allbackups { Some(i) == first_backup } else { s.backup == backup };
                *t = in_tier && s.usable();
                let ok = *t && !avoid.contains(&i);
                usable |= ok;
                *e = ok && s.has_room();
                any |= *e;
            }
            if any {
                return Snap::Some;
            }
            if usable {
                return Snap::Full;
            }
        }
        Snap::None
    }

    /// Smooth WRR over the tier. Avoided servers are stepped over without resetting
    /// the state, so retries do not disturb the rotation.
    fn pick_round_robin(&self, tier: &[bool], elig: &[bool]) -> Option<usize> {
        let servers = &self.pool.servers;
        let mut st = self.rr.borrow_mut();
        let RrState { mask, current } = &mut *st;

        let total: usize = servers
            .iter()
            .zip(tier)
            .filter(|(_, t)| **t)
            .map(|(s, _)| usize::from(s.effective_weight()))
            .sum();
        if mask.as_slice() != tier {
            mask.copy_from_slice(tier);
            current.iter_mut().for_each(|c| *c = 0);
            for _ in 0..self.thread_index % total.max(1) {
                wrr_step(servers, current, tier);
            }
        }
        // Every server of the tier comes up within one full cycle of `total` steps.
        for _ in 0..total.max(1) {
            let i = wrr_step(servers, current, tier)?;
            if elig[i] {
                return Some(i);
            }
        }
        None
    }

    fn pick_least_conn(&self, elig: &[bool]) -> Option<usize> {
        let servers = &self.pool.servers;
        let n = servers.len();
        let start = self.lc_next.get();
        let mut best: Option<usize> = None;
        for k in 0..n {
            let i = (start + k) % n;
            if !elig[i] {
                continue;
            }
            best = Some(match best {
                None => i,
                Some(b) => {
                    // active_i / w_i < active_b / w_b, без деления и без переполнения u64.
                    let (si, sb) = (&servers[i], &servers[b]);
                    let lhs = u64::from(si.active()) * u64::from(sb.effective_weight());
                    let rhs = u64::from(sb.active()) * u64::from(si.effective_weight());
                    if lhs < rhs { i } else { b }
                }
            });
        }
        let b = best?;
        self.lc_next.set((b + 1) % n);
        Some(b)
    }

    /// Power of N choices: N servers drawn at random among the eligible (with replacement); the
    /// one with the lowest `active / weight` wins.
    fn pick_random_draws(&self, elig: &[bool], draws: u32) -> Option<usize> {
        let servers = &self.pool.servers;
        let count = elig.iter().filter(|&&e| e).count();
        if count == 0 {
            return None;
        }
        let mut best: Option<usize> = None;
        for _ in 0..draws.max(1) {
            let r = ((u128::from(self.next_random()) * count as u128) >> 64) as usize;
            let i = elig.iter().enumerate().filter(|(_, e)| **e).nth(r).map(|(i, _)| i)?;
            best = Some(match best {
                None => i,
                Some(b) => {
                    let (si, sb) = (&servers[i], &servers[b]);
                    let lhs = u64::from(si.active()) * u64::from(sb.effective_weight());
                    let rhs = u64::from(sb.active()) * u64::from(si.effective_weight());
                    if lhs < rhs { i } else { b }
                }
            });
        }
        best
    }

    fn pick_random(&self, elig: &[bool]) -> Option<usize> {
        let servers = &self.pool.servers;
        let total: u64 = servers
            .iter()
            .zip(elig)
            .filter(|(_, e)| **e)
            .map(|(s, _)| u64::from(s.effective_weight()))
            .sum();
        if total == 0 {
            return None;
        }
        let r = self.next_random();
        // Равномерное целое в [0, total) через умножение (без взятия остатка).
        let target = ((u128::from(r) * u128::from(total)) >> 64) as u64;
        let mut acc = 0u64;
        let mut last = None;
        for (i, (s, &e)) in servers.iter().zip(elig).enumerate() {
            if !e {
                continue;
            }
            acc += u64::from(s.effective_weight());
            last = Some(i);
            if target < acc {
                return Some(i);
            }
        }
        last
    }

    fn pick_hrw(&self, elig: &[bool], key: u64) -> Option<usize> {
        // Взвешенный HRW: у каждого сервера i свой u_i = U(client, i) в (0, 1);
        // score_i = -w_i / ln(u_i). Если -ln(u_i) ~ Exp(1), то P(сервер i максимален) = w_i / sum(w).
        // Сервер, которого нет в наборе, в сравнение не попадает, поэтому переезжают
        // только клиенты упавшего сервера.
        let mut best: Option<(f64, usize)> = None;
        for (i, (s, &e)) in self.pool.servers.iter().zip(elig).enumerate() {
            if !e {
                continue;
            }
            let h = mix64(key ^ s.key);
            // 52 бита: u строго внутри (0, 1), ln(u) не равен 0 и не бесконечен.
            let u = ((h >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
            let score = -f64::from(s.effective_weight()) / u.ln();
            if best.is_none_or(|(bs, _)| score > bs) {
                best = Some((score, i));
            }
        }
        best.map(|(_, i)| i)
    }

    fn next_random(&self) -> u64 {
        // xorshift64 (Marsaglia), состояние ненулевое по построению.
        let mut x = self.rng.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng.set(x);
        x
    }
}

/// Один шаг smooth-WRR по допустимым серверам (как в nginx): каждому прибавить вес,
/// выбрать максимум (ничья — меньший индекс), у выбранного вычесть сумму весов.
fn wrr_step(servers: &[Arc<Server>], current: &mut [i64], elig: &[bool]) -> Option<usize> {
    let mut total: i64 = 0;
    let mut best: Option<usize> = None;
    for (i, (s, &e)) in servers.iter().zip(elig).enumerate() {
        if !e {
            continue;
        }
        let w = i64::from(s.effective_weight());
        total += w;
        current[i] += w;
        if best.is_none_or(|b| current[i] > current[b]) {
            best = Some(i);
        }
    }
    let b = best?;
    current[b] -= total;
    Some(b)
}

/// Хеш клиента: IPv4 или IPv6 адрес в одно 64-битное значение.
fn client_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(a) => mix64(u64::from(u32::from(a)) ^ CLIENT_TAG_V4),
        IpAddr::V6(a) => {
            let v = u128::from(a);
            mix64((v >> 64) as u64 ^ mix64(v as u64 ^ CLIENT_TAG_V6))
        }
    }
}

/// Финализатор SplitMix64: дешёвое перемешивание битов без зависимостей.
fn addr_key(addr: SocketAddr) -> u64 {
    let ip = client_key(addr.ip());
    mix64(ip ^ mix64(u64::from(addr.port()) ^ 0x9e37_79b9_7f4a_7c15))
}

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
