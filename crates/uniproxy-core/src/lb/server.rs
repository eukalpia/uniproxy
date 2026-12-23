//! A backend server: weight, admin state, health and the connection count.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering, Ordering::Relaxed};

use super::history::{History, Past};
use super::place::{Change, Place};
use super::queue::WaitQueue;
use uniproxy_rt::note;

/// Сервер бэкенда. Вес и флаг backup неизменны; `active` и `up` меняются из разных потоков.
pub struct Server {
    /// Its name and its addresses.
    pub(super) place: Place,
    /// When the operator was last told why the server cannot be reached; [`NEVER`] at first.
    pub(super) told_at_ms: AtomicU64,
    /// Вес из конфига (HAProxy initial weight). Текущий — [`Server::weight`].
    pub initial_weight: u16,
    pub backup: bool,
    /// Текущий вес; 0 — сервер не получает новых запросов (runtime API `set weight`).
    pub(super) weight: AtomicU16,
    /// Лимит одновременных соединений (HAProxy `maxconn`); 0 — без лимита.
    pub(super) max_connections: AtomicU32,
    /// [`AdminState`] как u8.
    pub(super) admin: AtomicU8,
    /// Активные проверки включены (runtime API `disable health`).
    pub(super) checks: AtomicBool,
    /// HAProxy `slowstart`, мс; 0 — нет. После возврата в строй вес растёт от ~0 до полного.
    pub(super) slowstart_ms: u32,
    /// Когда сервер последний раз стал UP (мс от `slow_epoch`); `u64::MAX` — не в разгоне.
    pub(super) up_at_ms: AtomicU64,
    /// TLS к серверу (HAProxy `ssl`); `None` — обычный TCP.
    pub tls: Option<crate::upstream::ServerTls>,
    /// HTTP/2 to the server: in the clear without asking first, over TLS if it agrees (ALPN).
    pub http2: bool,
    pub(super) active: AtomicU32,
    /// Состояние по активным и пассивным проверкам.
    pub(super) up: AtomicBool,
    pub(super) history: History,
    /// Агент сервера ответил `down`, `fail` или `stopped` (HAProxy `agent-check`).
    pub(super) agent_down: AtomicBool,
    /// Очередь пула: освобождённое место будит ожидающего.
    pub(super) queue: Arc<WaitQueue>,
    /// Hash of the name: reordering or adding servers in the config, or a server that moves,
    /// does not send unrelated clients elsewhere.
    pub(super) key: u64,
    /// Passive health counters (observe / error-limit / on-error), see [`crate::passive`].
    pub(super) passive: crate::passive::Passive,
    /// Persistence cookie value that names this server (HAProxy `cookie <value>`); `None`
    /// when the route has no cookie persistence.
    pub(super) cookie: Option<Box<[u8]>>,
    /// `minconn`: the lowest dynamic limit (0: static `max_connections`).
    pub(super) minconn: u32,
    /// `fullconn` of the pool (0: none). The dynamic limit ramps from `minconn` to
    /// `max_connections` as the pool's connections go from 0 to `fullconn`.
    pub(super) fullconn: u32,
    /// Connections held on all servers of this pool (for the dynamic limit).
    pub(super) beconn: Arc<AtomicU32>,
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

/// A time that has not come.
pub(super) const NEVER: u64 = u64::MAX;

impl Server {
    /// How the configuration names it: `app:8080`, `10.0.0.5:80`. For logs and statistics.
    pub fn name(&self) -> &str {
        self.place.name()
    }

    /// Where requests go now. `0.0.0.0:0` while its name has no address; then it is not up.
    pub fn addr(&self) -> SocketAddr {
        self.place.current()
    }

    /// The other addresses of its name.
    pub(crate) fn others(&self, but: SocketAddr) -> Vec<SocketAddr> {
        self.place.others(but)
    }

    /// `addr` answered.
    pub(crate) fn answered(&self, addr: SocketAddr) {
        self.place.answered(addr);
    }

    /// Whether its name has an address.
    pub fn is_placed(&self) -> bool {
        self.place.is_known()
    }

    /// Its name has these addresses now. Without any it gets no requests.
    pub fn move_to(&self, list: Vec<SocketAddr>) {
        let was_up = self.is_up();
        let name = self.name();
        match self.place.set(list) {
            Change::Same => return,
            Change::Appeared(at) => note!("server {name} is at {at}"),
            Change::Moved { from, to } => note!("server {name} has moved from {from} to {to}"),
            Change::Gone => note!("server {name} is gone: its name has no address for it"),
        }
        self.changed(was_up);
    }

    /// What finds out whether the server has moved, when it cannot be reached.
    pub(crate) fn when_unreachable(&self, ask: Box<dyn Fn() + Send + Sync>) {
        self.place.ask_with(ask);
    }

    /// The server could not be reached: its name is looked up again.
    pub fn lost(&self) {
        self.place.ask();
    }

    /// [`Server::lost`], and tells the operator why a request did not get a connection. At most
    /// once in ten seconds: a server that is gone fails every request.
    pub fn unreachable(&self, why: &std::io::Error) {
        const EVERY_MS: u64 = 10_000;
        self.lost();
        let (now, last) = (monotonic_ms(), self.told_at_ms.load(Relaxed));
        let due = last == NEVER || now.saturating_sub(last) >= EVERY_MS;
        if due && self.told_at_ms.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
            note!("server {}: no connection: {why}", self.name());
        }
    }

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

    /// Жив: есть адрес, проверки проходят, и агент (если он есть) не против.
    pub fn is_up(&self) -> bool {
        self.up.load(Relaxed) && !self.agent_down.load(Relaxed) && self.is_placed()
    }

    /// Итог проверок здоровья.
    pub fn set_up(&self, up: bool) {
        let was = self.is_up();
        self.up.store(up, Relaxed);
        self.changed(was);
    }

    /// What it counts as until its first check. That is no change: the statistics do not count it.
    pub(crate) fn begin(&self, up: bool) {
        self.up.store(up, Relaxed);
    }

    /// A check has failed, and the server was not down before.
    pub(crate) fn check_failed(&self) {
        self.history.check_failed();
    }

    pub fn past(&self) -> Past {
        self.history.read(monotonic_ms())
    }

    /// Ответ агента: `up` или `down`.
    pub fn set_agent_up(&self, up: bool) {
        let was = self.is_up();
        self.agent_down.store(!up, Relaxed);
        self.changed(was);
    }

    /// После изменения состояния; `was` — был ли сервер жив до него.
    fn changed(&self, was: bool) {
        let up = self.is_up();
        if up != was {
            self.history.changed(up, monotonic_ms());
        }
        if !up {
            return;
        }
        if !was && self.slowstart_ms > 0 {
            self.up_at_ms.store(monotonic_ms(), Relaxed);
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
        if since == NEVER {
            return w;
        }
        let elapsed = monotonic_ms().saturating_sub(since);
        if elapsed >= u64::from(self.slowstart_ms) {
            self.up_at_ms.store(NEVER, Relaxed);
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

    pub(super) fn has_room(&self) -> bool {
        let max = self.limit();
        max == 0 || self.active.load(Relaxed) < max
    }

    /// Takes one slot, never above the limit even under races between threads.
    pub(super) fn try_take(&self) -> bool {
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

/// Milliseconds since the first call (the runtime's cached clock when inside one).
pub(super) fn monotonic_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let epoch = *EPOCH.get_or_init(std::time::Instant::now);
    let now = uniproxy_rt::try_now().unwrap_or_else(std::time::Instant::now);
    now.saturating_duration_since(epoch).as_millis() as u64
}
