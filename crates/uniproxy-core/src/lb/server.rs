//! A backend server: weight, admin state, health and the connection count.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering, Ordering::Relaxed};

use super::history::{History, Past};
use crate::cut::{self, Why};
use crate::announce::Introduction;
use super::place::{Change, Place};
use super::queue::{WaitQueue, wake_oldest};
use uniproxy_addr::Addr;
use uniproxy_rt::note;

/// The numbers of servers, for this process. None is zero.
static NUMBERS: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_number() -> u64 {
    NUMBERS.fetch_add(1, Relaxed)
}

/// Сервер бэкенда. Вес и флаг backup неизменны; `active` и `up` меняются из разных потоков.
pub struct Server {
    /// No other server of the pool has it.
    pub(super) name: Box<str>,
    /// What its address is looked up by, and its addresses.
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
    /// The [`AdminState`] of the server that this one tracks; the stricter of the two counts.
    pub(super) inherited_admin: AtomicU8,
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
    /// PROXY header sent first on each new connection to it (HAProxy `send-proxy`).
    pub(super) send_proxy: Introduction,
    /// HAProxy `max-reuse`; `None` — no limit.
    pub(super) max_reuse: Option<u32>,
    pub(super) active: AtomicU32,
    /// Состояние по активным и пассивным проверкам.
    pub(super) up: AtomicBool,
    pub(super) history: History,
    /// Агент сервера ответил `down`, `fail` или `stopped` (HAProxy `agent-check`).
    pub(super) agent_down: AtomicBool,
    /// The server has an agent check in its configuration.
    pub(super) agent_configured: AtomicBool,
    /// `enable agent` and `disable agent`: whether the agent may change the weight and the admin
    /// state. Its checks run while this is set; a check that is running ends its work unheeded.
    pub(super) agent_enabled: AtomicBool,
    /// Очередь пула: освобождённое место будит ожидающего.
    pub(super) queue: Arc<WaitQueue>,
    /// Those who wait for this server and no other.
    pub(super) own_queue: WaitQueue,
    /// HAProxy `maxqueue`: the most that may wait in it; 0: any number.
    pub(super) maxqueue: u32,
    /// Hash of the name: reordering or adding servers in the config, or a server that moves,
    /// does not send unrelated clients elsewhere.
    pub(super) key: u64,
    /// Passive health counters (observe / error-limit / on-error), see [`crate::passive`].
    pub(super) passive: crate::passive::Passive,
    /// Set when its health checks begin.
    pub(super) checked: AtomicBool,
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
    /// HAProxy `track`: the server whose state this one takes. Set once, before any check runs.
    pub(super) tracked: OnceLock<Arc<Server>>,
    /// No other server has it, also not after a reload.
    pub(super) number: u64,
    /// How often its sessions have been ended.
    pub(super) cuts: AtomicU32,
    /// HAProxy `on-marked-down shutdown-sessions`.
    pub(super) cut_when_down: bool,
    /// HAProxy `on-marked-up shutdown-backup-sessions`: the backup servers whose sessions end when
    /// this one is back. Weak: they belong to the pool, as this one does.
    pub(super) cut_when_back: OnceLock<Vec<Weak<Server>>>,
    /// Servers that take their state from this one. Weak: a reload drops the old pools.
    pub(super) followers: Mutex<Vec<Weak<Server>>>,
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
    /// What it is called in the log, the statistics and the rules: see [`names`](super::names()).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its address as the configuration has it: `app:8080`, `10.0.0.5:80`.
    pub fn host(&self) -> &str {
        self.place.name()
    }

    /// Where requests go now. `0.0.0.0:0` while its name has no address; then it is not up.
    pub fn addr(&self) -> Addr {
        self.place.current()
    }

    /// The other addresses of its name.
    pub(crate) fn others(&self, but: Addr) -> Vec<Addr> {
        self.place.others(but)
    }

    /// `addr` answered.
    pub(crate) fn answered(&self, addr: Addr) {
        self.place.answered(addr);
    }

    /// Whether its name has an address.
    pub fn is_placed(&self) -> bool {
        self.place.is_known()
    }

    /// A resolver gives the addresses of its name: one set by hand lasts until the next answer.
    pub fn is_name_resolved(&self) -> bool {
        self.place.is_asked()
    }

    /// Its name has these addresses now. Without any it gets no requests. A unix socket has a name
    /// of another kind: nothing changes for it.
    pub fn move_to(&self, list: Vec<SocketAddr>) {
        let name = self.name();
        self.change(|| match self.place.set(list) {
            Change::Same => {}
            Change::Appeared(at) => note!("server {name} is at {at}"),
            Change::Moved { from, to } => note!("server {name} has moved from {from} to {to}"),
            Change::Gone => note!("server {name} is gone: its name has no address for it"),
        });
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
            self.wake_waiting();
        }
    }

    /// How it is told of its clients: the PROXY header first on each new connection, if any.
    pub fn introduction(&self) -> &Introduction {
        &self.send_proxy
    }

    /// How many requests after the first one a connection to this server may carry; `None`: any.
    pub fn max_reuse(&self) -> Option<u32> {
        self.max_reuse
    }

    pub fn max_connections(&self) -> u32 {
        self.max_connections.load(Relaxed)
    }

    /// Persistence cookie value that names this server, if the route has cookie persistence.
    pub fn cookie_id(&self) -> Option<&[u8]> {
        self.cookie.as_deref()
    }

    /// The id that stick tables keep for this server: the low 32 bits of the hash of its
    /// address in the configuration. It
    /// does not change when servers are added or reordered in the configuration.
    pub fn stick_id(&self) -> i32 {
        self.key as u32 as i32
    }

    /// Меняет лимит соединений; 0 — без лимита. Освободившиеся места будят очередь.
    pub fn set_max_connections(&self, n: u32) {
        self.max_connections.store(n, Relaxed);
        self.wake_waiting();
    }

    pub fn admin_state(&self) -> AdminState {
        match self.admin.load(Relaxed).max(self.inherited_admin.load(Relaxed)) {
            0 => AdminState::Ready,
            1 => AdminState::Drain,
            _ => AdminState::Maint,
        }
    }

    pub fn set_admin_state(&self, st: AdminState) {
        self.change(|| self.admin.store(st as u8, Relaxed));
    }

    /// Пассивные счётчики ошибок (observe, error-limit, on-error).
    pub fn passive(&self) -> &crate::passive::Passive {
        &self.passive
    }

    /// Активные проверки включены (и сервер не в обслуживании).
    pub fn checks_enabled(&self) -> bool {
        !self.is_tracking() && self.checks.load(Relaxed) && self.admin_state() != AdminState::Maint
    }

    pub fn set_checks_enabled(&self, on: bool) {
        self.checks.store(on, Relaxed);
    }

    /// Может получать новые запросы: жив, в состоянии ready и с ненулевым весом.
    pub fn usable(&self) -> bool {
        self.is_up() && self.admin_state() == AdminState::Ready && self.weight() > 0
    }

    /// Whether it takes a request that is meant for it and for no other: by `use_server`, a
    /// cookie or a stick table. Such requests still come to a server that is draining or has the
    /// weight 0; those only keep the balancer from choosing it.
    pub fn takes_its_own(&self) -> bool {
        self.is_up() && self.admin_state() != AdminState::Maint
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
        self.change(|| self.up.store(up, Relaxed));
    }

    /// Whether anything checks it.
    pub fn is_checked(&self) -> bool {
        self.checked.load(Relaxed)
    }

    /// What it counts as until its first check. That is no change: the statistics do not count it.
    pub(crate) fn begin(&self, up: bool) {
        if self.is_tracking() {
            return; // the state comes from the tracked server
        }
        self.checked.store(true, Relaxed);
        self.up.store(up, Relaxed);
        self.pass_on(true);
    }

    /// A check has failed, and the server was not down before.
    pub(crate) fn check_failed(&self) {
        self.history.check_failed();
    }

    pub fn past(&self) -> Past {
        self.history.read(monotonic_ms())
    }

    /// The most requests that waited for this server alone at once (`qmax` of `show stat`).
    pub fn queued_most(&self) -> usize {
        self.own_queue.most()
    }

    /// Whether the configuration has an agent check on this server.
    pub fn agent_configured(&self) -> bool {
        self.agent_configured.load(Relaxed)
    }

    pub fn set_agent_configured(&self) {
        self.agent_configured.store(true, Relaxed);
    }

    /// Whether the agent is enabled (`enable agent`): the default when it is configured.
    pub fn agent_enabled(&self) -> bool {
        self.agent_enabled.load(Relaxed)
    }

    pub fn set_agent_enabled(&self, on: bool) {
        self.agent_enabled.store(on, Relaxed);
    }

    /// Ответ агента: `up` или `down`.
    pub fn set_agent_up(&self, up: bool) {
        self.change(|| self.agent_down.store(!up, Relaxed));
    }

    /// Changes the state with `how`, and does all that follows from it.
    pub(super) fn change(&self, how: impl FnOnce()) {
        let (was_up, was_in_service) = (self.is_up(), self.takes_its_own());
        how();
        let (up, in_service) = (self.is_up(), self.takes_its_own());
        if up != was_up {
            self.history.changed(up, monotonic_ms());
        }
        if up && !was_up && self.slowstart_ms > 0 {
            self.up_at_ms.store(monotonic_ms(), Relaxed);
        }
        if was_in_service && !in_service && self.cut_when_down {
            self.end_sessions(Why::Down);
        }
        if in_service && !was_in_service && self.weight() > 0 {
            let worse = self.cut_when_back.get().into_iter().flatten().filter_map(Weak::upgrade);
            worse.for_each(|s| s.end_sessions(Why::BetterIsUp));
        }
        self.wake_waiting();
        self.pass_on(false);
    }

    /// Ends all its sessions, on every thread.
    pub fn end_sessions(&self, why: Why) {
        // Counted first: one that is about to begin is not on any list yet, and looks here.
        self.cuts.fetch_add(1, Ordering::SeqCst);
        cut::order(self.number, why);
    }

    /// How often its sessions have been ended.
    pub(crate) fn cuts(&self) -> u32 {
        self.cuts.load(Ordering::SeqCst)
    }

    /// No other server of this process has it; it is not zero.
    pub fn number(&self) -> u64 {
        self.number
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

    /// A place on it is free.
    pub(super) fn wake_next(&self) {
        wake_oldest(&self.own_queue, &self.queue);
    }

    /// Something else about it has changed. Everybody looks again: at worst there is no server
    /// left for them, and they need not wait for one.
    fn wake_waiting(&self) {
        self.own_queue.wake_all();
        self.queue.wake_all();
    }

    /// Requests that wait for this server and no other.
    pub fn queued(&self) -> usize {
        self.own_queue.len()
    }

    /// Whether as many wait for it as may (`maxqueue`).
    pub(super) fn queue_is_full(&self) -> bool {
        self.maxqueue > 0 && self.queued() >= self.maxqueue as usize
    }

    pub(super) fn has_room(&self) -> bool {
        let max = self.limit();
        max == 0 || self.active.load(Ordering::SeqCst) < max
    }

    /// Takes one slot, never above the limit even under races between threads.
    pub(super) fn try_take(&self) -> bool {
        let max = self.limit();
        if max == 0 {
            self.active.fetch_add(1, Relaxed);
            return true;
        }
        let mut cur = self.active.load(Ordering::SeqCst);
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
