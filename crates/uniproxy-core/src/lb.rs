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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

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
    /// Взвешенное rendezvous (HRW) хеширование по IP клиента.
    Source,
    /// Первый доступный сервер в порядке конфига.
    First,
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
            Balance::Source => Ok(Algo::Source),
            Balance::First => Ok(Algo::First),
            Balance::Uri => Err(UnsupportedBalance("uri")),
            Balance::Header(_) => Err(UnsupportedBalance("header")),
        }
    }
}

/// Сервер бэкенда. Вес и флаг backup неизменны; `active` и `up` меняются из разных потоков.
pub struct Server {
    pub addr: SocketAddr,
    pub weight: u16,
    pub backup: bool,
    active: AtomicU32,
    up: AtomicBool,
    /// Hash of `addr`: Source hashing keys on the address, so reordering or adding
    /// servers in the config does not move unrelated clients.
    key: u64,
}

impl Server {
    /// Число соединений, которые сейчас держат `Lease` на этом сервере.
    pub fn active(&self) -> u32 {
        self.active.load(Relaxed)
    }

    pub fn is_up(&self) -> bool {
        self.up.load(Relaxed)
    }

    pub fn set_up(&self, up: bool) {
        self.up.store(up, Relaxed);
    }
}

/// Пул серверов одного бэкенда. Разделяется через `Arc`, без блокировок на пути выбора.
pub struct Pool {
    servers: Vec<Arc<Server>>,
    algo: Algo,
}

impl Pool {
    /// Создаёт пул. Каждый сервер стартует `up`.
    ///
    /// # Panics
    /// Если вес сервера равен 0. Конфиг гарантирует диапазон 1..=256.
    pub fn new(servers: Vec<(SocketAddr, u16, bool)>, balance: Algo) -> Arc<Pool> {
        let servers = servers
            .into_iter()
            .map(|(addr, weight, backup)| {
                assert!(weight > 0, "server {addr}: weight must be positive");
                Arc::new(Server {
                    addr,
                    weight,
                    backup,
                    active: AtomicU32::new(0),
                    up: AtomicBool::new(true),
                    key: addr_key(addr),
                })
            })
            .collect();
        Arc::new(Pool {
            servers,
            algo: balance,
        })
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
    fn new(server: Arc<Server>, index: usize) -> Lease {
        server.active.fetch_add(1, Relaxed);
        Lease { server, index }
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
        self.server.active.fetch_sub(1, Relaxed);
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
    pub fn pick(&self, client: IpAddr, avoid: &[usize]) -> Option<Lease> {
        let mut elig = self.eligible.borrow_mut();
        let mut tier = self.tier.borrow_mut();
        if !self.snapshot(&mut tier, &mut elig, avoid) {
            return None;
        }
        let elig: &[bool] = &elig;
        let idx = match self.pool.algo {
            Algo::RoundRobin => self.pick_round_robin(&tier, elig),
            Algo::LeastConn => self.pick_least_conn(elig),
            Algo::Random => self.pick_random(elig),
            Algo::Source => self.pick_source(elig, client),
            Algo::First => elig.iter().position(|&e| e),
        }?;
        Some(Lease::new(Arc::clone(&self.pool.servers[idx]), idx))
    }

    /// Fills `tier` with the up servers of the tier in use and `elig` with those of
    /// them not in `avoid`. Primaries are used while at least one up primary is not
    /// avoided; otherwise backups (so a retry after every primary refused still gets a
    /// chance). Returns whether anything is eligible.
    fn snapshot(&self, tier: &mut [bool], elig: &mut [bool], avoid: &[usize]) -> bool {
        let servers = &self.pool.servers;
        for backup in [false, true] {
            let mut any = false;
            for (i, ((t, e), s)) in tier.iter_mut().zip(elig.iter_mut()).zip(servers).enumerate() {
                *t = s.backup == backup && s.is_up();
                *e = *t && !avoid.contains(&i);
                any |= *e;
            }
            if any {
                return true;
            }
        }
        false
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
            .map(|(s, _)| usize::from(s.weight))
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
                    let lhs = u64::from(si.active()) * u64::from(sb.weight);
                    let rhs = u64::from(sb.active()) * u64::from(si.weight);
                    if lhs < rhs { i } else { b }
                }
            });
        }
        let b = best?;
        self.lc_next.set((b + 1) % n);
        Some(b)
    }

    fn pick_random(&self, elig: &[bool]) -> Option<usize> {
        let servers = &self.pool.servers;
        let total: u64 = servers
            .iter()
            .zip(elig)
            .filter(|(_, e)| **e)
            .map(|(s, _)| u64::from(s.weight))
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
            acc += u64::from(s.weight);
            last = Some(i);
            if target < acc {
                return Some(i);
            }
        }
        last
    }

    fn pick_source(&self, elig: &[bool], client: IpAddr) -> Option<usize> {
        // Взвешенный HRW: у каждого сервера i свой u_i = U(client, i) в (0, 1);
        // score_i = -w_i / ln(u_i). Если -ln(u_i) ~ Exp(1), то P(сервер i максимален) = w_i / sum(w).
        // Сервер, которого нет в наборе, в сравнение не попадает, поэтому переезжают
        // только клиенты упавшего сервера.
        let key = client_key(client);
        let mut best: Option<(f64, usize)> = None;
        for (i, (s, &e)) in self.pool.servers.iter().zip(elig).enumerate() {
            if !e {
                continue;
            }
            let h = mix64(key ^ s.key);
            // 52 бита: u строго внутри (0, 1), ln(u) не равен 0 и не бесконечен.
            let u = ((h >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
            let score = -f64::from(s.weight) / u.ln();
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
        let w = i64::from(s.weight);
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
