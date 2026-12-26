//! A backend server: weight, admin state, health and the connection count.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering, Ordering::Relaxed, fence};

use super::checked::Hurry;
use super::dyncookie::{Cookie, Dynamic, DynamicCookies};
use super::history::{History, Past};
use super::idle::Idle;
use super::kept::Kept;
use super::lease::Held;
use super::keys::name_key;
use super::place::{Change, Place};
use super::pool::{Pool, ServerSpec, Stays};
use super::queue::{Length, Line};
use super::rooms::Rooms;
use crate::announce::Introduction;
use crate::cut::{self, Why};
use crate::health::CheckLayer;
use crate::way::Way;
use uniproxy_addr::Addr;
use uniproxy_rt::note;
use uniproxy_stats::Tally;

/// The numbers of servers, for this process. None is zero.
static NUMBERS: AtomicU64 = AtomicU64::new(1);

pub(super) fn stick_id(name: &str) -> i32 {
    name_key(name) as u32 as i32
}

/// What the servers of a pool have in common.
#[derive(Clone)]
pub(super) struct Shared {
    /// Those who wait for a place on one of them.
    pub line: Arc<Line>,
    /// Places held on all of them, counted for the servers with a dynamic limit while there is one.
    held: Arc<AtomicU32>,
    /// Some server has a `minconn`. As long as none has, no request pays for `held`.
    follows_load: Arc<AtomicBool>,
    /// Some server has a `slowstart`.
    pub warms_up: Arc<AtomicBool>,
    /// `None`: the backend has no cookies at all.
    pub(super) cookies: Option<Arc<DynamicCookies>>,
    /// `fullconn` (0: none). The dynamic limit of a server ramps from `minconn` to
    /// `max_connections` as the [load](Shared::load) goes from 0 to this.
    fullconn: u32,
    /// Weak: the pool holds its servers.
    pool: Weak<Pool>,
}

impl Shared {
    pub fn new(pool: Weak<Pool>, fullconn: u32, cookies: Option<Arc<DynamicCookies>>) -> Shared {
        Shared { line: Arc::default(), held: Arc::default(), follows_load: Arc::default(), warms_up: Arc::default(), fullconn, pool, cookies }
    }

    /// A server is made as `spec` says. (Places that are held by then are not counted: in a pool that
    /// gets its first `minconn` while it runs, the limit follows the load late.)
    pub fn expect(&self, spec: &ServerSpec) {
        if spec.minconn.is_some() && self.fullconn > 0 {
            self.follows_load.store(true, Relaxed);
        }
        if spec.slowstart.is_some() {
            self.warms_up.store(true, Relaxed);
        }
    }

    pub fn follows_load(&self) -> bool {
        self.follows_load.load(Relaxed)
    }

    /// The requests of the pool, as HAProxy's `beconn`: those that have a place and those that wait.
    fn load(&self) -> u32 {
        let waiting = u32::try_from(self.line.len()).unwrap_or(u32::MAX);
        self.held.load(Ordering::SeqCst).saturating_add(waiting)
    }
}

/// Сервер бэкенда. Вес и флаг backup неизменны; `active` и `up` меняются из разных потоков.
pub struct Server {
    /// No other server of the pool has it.
    pub(super) name: Box<str>,
    /// HAProxy `guid`, as the configuration gives it.
    pub(super) guid: Option<Box<str>>,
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
    /// HAProxy `slowstart`, мс; 0 — нет. После возврата в строй вес и лимит соединений растут от ~0 до
    /// полного.
    pub(super) slowstart_ms: u32,
    /// Когда сервер последний раз стал UP (мс от `slow_epoch`); `u64::MAX` — не в разгоне.
    pub(super) up_at_ms: AtomicU64,
    /// TLS к серверу (HAProxy `ssl`); `None` — обычный TCP.
    pub tls: Option<crate::upstream::ServerTls>,
    way: Option<Arc<Way>>,
    /// HTTP/2 to the server: in the clear without asking first, over TLS if it agrees (ALPN).
    pub http2: bool,
    /// A WebSocket goes to it over HTTP/1.1, whatever it says of HTTP/2 (HAProxy `ws h1`).
    pub websocket_h1: bool,
    /// HAProxy `idle-ping`: how long it may say nothing on a connection of HTTP/2 before it is asked
    /// whether it is there.
    pub idle_ping: Option<Duration>,
    /// Its connections are counted, those that rest included (HAProxy `strict-maxconn`).
    rooms: Option<Arc<Rooms>>,
    /// PROXY header sent first on each new connection to it (HAProxy `send-proxy`).
    pub(super) send_proxy: Introduction,
    /// HAProxy `max-reuse`; `None` — no limit.
    pub(super) max_reuse: Option<u32>,
    /// Connections to it that wait for a request.
    pub idle: Idle,
    non_stick: bool,
    /// HAProxy `redir`: GET and HEAD are answered with a redirect to this place, followed by the path.
    pub redirect: Option<Arc<str>>,
    pub(super) active: AtomicU32,
    /// Состояние по активным и пассивным проверкам.
    pub(super) up: AtomicBool,
    pub(super) history: History,
    /// What the state file keeps of it, see [`super::kept`].
    pub(super) kept: Kept,
    /// Where its checks go instead, see [`super::elsewhere`].
    pub(super) elsewhere: Mutex<super::elsewhere::Elsewhere>,
    /// Агент сервера ответил `down`, `fail` или `stopped` (HAProxy `agent-check`).
    pub(super) agent_down: AtomicBool,
    /// The server has an agent check in its configuration.
    pub(super) agent_configured: AtomicBool,
    /// `enable agent` and `disable agent`: whether the agent has a say. Its checks run while this is set; a
    /// check that is running ends its work unheeded.
    pub(super) agent_enabled: AtomicBool,
    /// What it has of its pool.
    shared: Shared,
    /// Its number in the pool, as HAProxy's `id`: 1 is the first.
    id: u32,
    stick_id: i32,
    /// Its counters, once somebody counts.
    tally: OnceLock<Arc<Tally>>,
    /// A rule of the configuration names it.
    named: AtomicBool,
    /// It has been taken out of the pool.
    gone: AtomicBool,
    /// It is to be taken out as soon as nothing uses it.
    leaving: AtomicBool,
    /// `health stopping`: no new clients, while those that are meant for it still come (as HAProxy's
    /// `SRV_ST_STOPPING`). A tracking server takes it from the server it follows.
    pub(super) stopping: AtomicBool,
    /// Serializes the changes of this server (see [`Server::change`]). Who has it may want that of a
    /// server which tracks this one, and never the other way round: tracking is a tree.
    changing: Mutex<()>,
    /// How many wait for this server and no other.
    pub(super) own_queue: Length,
    /// HAProxy `maxqueue`: the most that may wait in it; 0: any number.
    pub(super) maxqueue: u32,
    /// Hash of the name: reordering or adding servers in the config, or a server that moves,
    /// does not send unrelated clients elsewhere.
    pub(super) key: u64,
    /// Passive health counters (observe / error-limit / on-error), see [`crate::passive`].
    pub(super) passive: crate::passive::Passive,
    /// Set when its health checks begin.
    pub(super) checked: AtomicU8,
    /// Its next health check is to run at once.
    pub(super) hurry: Hurry,
    /// Persistence cookie value that names this server (HAProxy `cookie <value>`); `None`
    /// when the route has no cookie persistence.
    pub(super) cookie: Option<Box<[u8]>>,
    /// Goes before `cookie`.
    dynamic: Option<Dynamic>,
    /// `minconn`: the lowest dynamic limit (0: static `max_connections`).
    pub(super) minconn: u32,
    /// HAProxy `track`: the server whose state this one takes. Set once, before any check runs.
    pub(super) tracked: OnceLock<Arc<Server>>,
    /// No other server has it, also not after a reload.
    pub(super) number: u64,
    /// How often its sessions have been ended.
    pub(super) cuts: AtomicU32,
    /// HAProxy `on-marked-down shutdown-sessions`.
    pub(super) cut_when_down: bool,
    /// HAProxy `on-marked-up shutdown-backup-sessions`: the sessions of the backup servers end when
    /// this one is back.
    cut_backups_when_back: bool,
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
    pub(super) fn new(spec: ServerSpec, name: String, id: u32, shared: &Shared) -> Server {
        let server = Server {
            stick_id: stick_id(&name),
            guid: spec.guid.clone(),
            name: name.into_boxed_str(),
            key: name_key(&spec.addrs.name),
            place: Place::new(spec.addrs),
            told_at_ms: AtomicU64::new(NEVER),
            initial_weight: spec.weight,
            weight: AtomicU16::new(spec.weight),
            backup: spec.backup,
            max_connections: AtomicU32::new(spec.max_connections.unwrap_or(0)),
            admin: AtomicU8::new(if spec.disabled { AdminState::Maint } else { AdminState::Ready } as u8),
            inherited_admin: AtomicU8::new(AdminState::Ready as u8),
            checks: AtomicBool::new(true),
            slowstart_ms: spec.slowstart.map_or(0, |d| d.as_millis().min(u32::MAX as u128) as u32),
            up_at_ms: AtomicU64::new(NEVER),
            tls: spec.tls,
            way: spec.way,
            http2: spec.http2,
            websocket_h1: spec.websocket_h1,
            idle_ping: spec.idle_ping,
            rooms: spec.strict.then(|| Arc::new(Rooms::new(spec.max_connections.unwrap_or(0)))),
            send_proxy: spec.send_proxy,
            max_reuse: spec.max_reuse,
            idle: Idle::new(spec.idle),
            non_stick: spec.non_stick,
            redirect: spec.redirect,
            active: AtomicU32::new(0),
            up: AtomicBool::new(true),
            history: History::from(monotonic_ms()),
            kept: Kept::new(spec.disabled),
            elsewhere: Mutex::default(),
            agent_down: AtomicBool::new(false),
            agent_configured: AtomicBool::new(false),
            agent_enabled: AtomicBool::new(true),
            shared: shared.clone(),
            id,
            tally: OnceLock::new(),
            named: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            own_queue: Length::default(),
            maxqueue: spec.maxqueue,
            passive: crate::passive::Passive::default(),
            checked: AtomicU8::new(0),
            hurry: Hurry::default(),
            leaving: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            changing: Mutex::new(()),
            cookie: spec.cookie.map(|c| c.into_bytes().into_boxed_slice()),
            dynamic: shared.cookies.clone().filter(|_| spec.dynamic).map(Dynamic::new),
            minconn: spec.minconn.unwrap_or(0),
            tracked: OnceLock::new(),
            number: NUMBERS.fetch_add(1, Relaxed),
            cuts: AtomicU32::new(0),
            cut_when_down: spec.cut_when_down,
            cut_backups_when_back: spec.cut_backups_when_back && !spec.backup,
            followers: Mutex::new(Vec::new()),
        };
        server.refresh_cookie();
        server
    }

    /// What it is called in the log, the statistics and the rules: see [`names`](super::names()).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// How the connections to it are made; `None`: nothing special.
    pub fn way(&self) -> Option<&Arc<Way>> {
        self.way.as_ref()
    }

    /// Where its connections are counted, if there is a strict limit for them.
    pub(crate) fn rooms(&self) -> Option<&Arc<Rooms>> {
        self.rooms.as_ref()
    }

    /// Whether other servers at the same address must not use its connections: they are counted.
    pub fn keeps_connections(&self) -> bool {
        self.rooms.is_some()
    }

    /// Its number in the pool: 1 is the first of the configuration. One that is added takes the
    /// first that is free.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// HAProxy `guid` of the server, if it has one.
    pub fn guid(&self) -> Option<&str> {
        self.guid.as_deref()
    }

    /// Its counters.
    pub fn tally(&self) -> Option<&Arc<Tally>> {
        self.tally.get()
    }

    /// What happens to it is counted in `tally` from now on. The first one stays.
    pub(crate) fn count_in(&self, tally: Arc<Tally>) {
        let _ = self.tally.set(tally);
    }

    /// Says that a rule of the configuration names it: it cannot be [removed](Pool::remove).
    pub fn keep(&self) {
        self.named.store(true, Relaxed);
    }

    /// Whether it has been taken out of its pool. What is left of its requests ends as usual.
    pub fn is_gone(&self) -> bool {
        self.gone.load(Relaxed)
    }

    /// Whether a rule of the configuration names it, or another server tracks it.
    pub fn is_needed(&self) -> bool {
        self.named.load(Relaxed) || self.is_tracked()
    }

    /// Whether it can be taken out of its pool.
    pub fn may_go(&self) -> Result<(), Stays> {
        if self.is_needed() {
            return Err(Stays::Named);
        }
        if self.admin_state() != AdminState::Maint {
            return Err(Stays::NotInMaintenance);
        }
        if self.active() > 0 || self.queued() > 0 {
            return Err(Stays::InUse);
        }
        Ok(())
    }

    /// Puts it into maintenance, to be taken out of its pool as soon as nothing uses it (HAProxy
    /// `purge server`). Whoever sets its state after that keeps it.
    pub fn retire(&self) {
        self.set_admin_state(AdminState::Maint);
        self.leaving.store(true, Relaxed);
    }

    /// Whether it is still to go; see [`Server::retire`].
    pub fn is_leaving(&self) -> bool {
        self.leaving.load(Relaxed)
    }

    pub(super) fn leave(&self) {
        self.gone.store(true, Relaxed);
    }

    /// Its address as the configuration has it: `app:8080`, `10.0.0.5:80`.
    pub fn host(&self) -> &str {
        self.place.name()
    }

    /// What the resolver of its name knows it by.
    pub(crate) fn asked_as(&self) -> &str {
        self.place.asked_as()
    }

    /// Its host and port as a `Host` or an `:authority` has them, for a request of our own.
    pub fn authority(&self) -> String {
        self.place.authority()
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
            Change::Appeared(at) => {
                note!("server {name} is at {at}");
                self.comes_back();
            }
            Change::Moved { from, to } => {
                note!("server {name} has moved from {from} to {to}");
                self.is_another();
            }
            Change::Gone => note!("server {name} is gone: its name has no address for it"),
        });
        self.refresh_cookie();
    }

    /// The same for one that nobody uses yet: as if it had been made with these addresses. It has not come back, and
    /// there is nothing to tell.
    pub(crate) fn begin_at(&self, list: Vec<SocketAddr>) {
        {
            let _turn = self.turn();
            let _ = self.place.set(list);
        }
        self.pass_on_quietly();
        self.refresh_cookie();
    }

    /// The key of the dynamic cookies has changed, or the address.
    pub(super) fn refresh_cookie(&self) {
        if let Some(dynamic) = &self.dynamic {
            dynamic.refresh(|| self.addr().inet());
        }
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
        let before = self.weight.swap(w.min(256), Relaxed);
        if (before > 0) != (w > 0) {
            self.look_again();
        }
    }

    /// How it is told of its clients: the PROXY header first on each new connection, if any.
    pub fn introduction(&self) -> &Introduction {
        &self.send_proxy
    }

    /// HAProxy `non-stick`: whether no stick entry is written for what it answers.
    pub fn non_stick(&self) -> bool {
        self.non_stick
    }

    /// How many requests after the first one a connection to this server may carry; `None`: any.
    pub fn max_reuse(&self) -> Option<u32> {
        self.max_reuse
    }

    pub fn max_connections(&self) -> u32 {
        self.max_connections.load(Relaxed)
    }

    /// The value of the persistence cookie that names this server, if the route has such cookies.
    pub fn cookie_id(&self) -> Option<Cookie<'_>> {
        let dynamic = self.dynamic.as_ref().and_then(Dynamic::cookie);
        dynamic.or_else(|| self.cookie.as_deref().map(Cookie::Given))
    }

    /// The id that stick tables keep for this server: the low 32 bits of the hash of its name.
    /// It does not change when servers come and go.
    pub fn stick_id(&self) -> i32 {
        self.stick_id
    }

    /// The same, or that of the address that it has now.
    pub fn stick_id_as(&self, by_address: bool) -> i32 {
        if by_address { stick_id(&self.addr().to_string()) } else { self.stick_id }
    }

    /// Меняет лимит соединений; 0 — без лимита. Новые места достаются тем, кто ждёт.
    pub fn set_max_connections(&self, n: u32) {
        self.max_connections.store(n, Relaxed);
        if let Some(rooms) = &self.rooms {
            rooms.set_most(n);
        }
        self.look_again();
    }

    pub fn admin_state(&self) -> AdminState {
        match self.admin.load(Relaxed).max(self.inherited_admin.load(Relaxed)) {
            0 => AdminState::Ready,
            1 => AdminState::Drain,
            _ => AdminState::Maint,
        }
    }

    pub fn set_admin_state(&self, st: AdminState) {
        self.leaving.store(false, Relaxed);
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

    /// Может получать новые запросы: жив, в состоянии ready и с ненулевым весом, и не уходит.
    pub fn usable(&self) -> bool {
        self.is_up() && self.admin_state() == AdminState::Ready && self.weight() > 0 && !self.is_stopping()
    }

    /// How far it is in its `slowstart`: the milliseconds since it came back, and those that it takes.
    /// `None`: it is as warm as it gets.
    pub(super) fn warm_up(&self) -> Option<(u64, u64)> {
        if self.slowstart_ms == 0 {
            return None;
        }
        let since = self.up_at_ms.load(Relaxed);
        if since == NEVER {
            return None;
        }
        let (elapsed, ms) = (monotonic_ms().saturating_sub(since), u64::from(self.slowstart_ms));
        if elapsed >= ms {
            // Unless it has come back once more in just this moment.
            let _ = self.up_at_ms.compare_exchange(since, NEVER, Relaxed, Relaxed);
            return None;
        }
        Some((elapsed, ms))
    }

    /// HAProxy's `throttle` of a server in its slowstart: the percentage of it that has passed, at
    /// least 1. `None` once it is over or when the server has none.
    pub fn slowstart_percent(&self) -> Option<u32> {
        self.warm_up().map(|(elapsed, ms)| ((100 * elapsed / ms) as u32).max(1))
    }

    /// `set server <b>/<s> health stopping`: it is up, takes no new clients and keeps those that
    /// are meant for it (see [`Server::takes_its_own`]).
    pub fn set_stopping(&self, on: bool) {
        self.change(|| self.stopping.store(on, Relaxed));
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Relaxed)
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

    /// The pool it is in, while that lives.
    pub fn pool(&self) -> Option<Arc<Pool>> {
        self.shared.pool.upgrade()
    }

    /// How far its health check goes; `None`: nothing checks it.
    pub fn check_layer(&self) -> Option<CheckLayer> {
        CheckLayer::from_u8(self.checked.load(Relaxed))
    }

    /// Forgets how many checks have failed and how often it went down.
    pub fn clear_past(&self) {
        self.history.clear();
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

    /// Whether its agent has taken it down.
    pub fn agent_says_down(&self) -> bool {
        self.agent_down.load(Relaxed)
    }

    /// Whether the agent is enabled (`enable agent`): the default when it is configured.
    pub fn agent_enabled(&self) -> bool {
        self.agent_enabled.load(Relaxed)
    }

    /// An agent that is disabled is not asked, so what it has said of the server's health holds no longer:
    /// otherwise a server that it has taken down would stay down.
    pub fn set_agent_enabled(&self, on: bool) {
        self.change(|| {
            self.agent_enabled.store(on, Relaxed);
            if !on {
                self.agent_down.store(false, Relaxed);
            }
        });
    }

    /// Ответ агента: `up` или `down`. Nothing if it is disabled.
    pub fn set_agent_up(&self, up: bool) {
        self.change(|| {
            if self.agent_enabled() {
                self.agent_down.store(!up, Relaxed);
            }
        });
    }

    /// The right to change its state.
    pub(super) fn turn(&self) -> MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state with `how`, and does all that follows from it. One change at a time: the state
    /// before `how` is the one that the transitions are judged by, so two changes must not read it
    /// in between each other's writes (a short down that another thread has already undone would
    /// otherwise end no sessions).
    pub(super) fn change<T>(&self, how: impl FnOnce() -> T) -> T {
        let _turn = self.turn();
        let (was_up, was_in_service) = (self.is_up(), self.takes_its_own());
        let (was_usable, was_in_maintenance) = (self.usable(), self.admin_state() == AdminState::Maint);
        let done = how();
        if was_in_maintenance && self.admin_state() != AdminState::Maint {
            self.comes_back();
        }
        let (up, in_service) = (self.is_up(), self.takes_its_own());
        if up != was_up {
            self.history.changed(up, monotonic_ms());
        }
        if in_service && !was_in_service {
            self.up_at_ms.store(monotonic_ms(), Relaxed);
        }
        if was_in_service && !in_service && self.cut_when_down {
            self.end_sessions(Why::Down);
        }
        if in_service && !was_in_service && self.weight() > 0 && self.cut_backups_when_back
            && let Some(pool) = self.shared.pool.upgrade()
        {
            pool.servers().iter().filter(|s| s.backup).for_each(|s| s.end_sessions(Why::BetterIsUp));
        }
        if self.usable() != was_usable || in_service != was_in_service {
            self.look_again();
        }
        self.pass_on(false);
        done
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
        match self.warm_up() {
            Some((elapsed, ms)) if w > 0 => ((u64::from(w) * elapsed / ms) as u16).max(1),
            _ => w,
        }
    }

    /// The connection limit now (0: none), as HAProxy's `srv_dynamic_maxconn`: during `slowstart` a part of
    /// it, and at least one, so that a cold server is not filled at once.
    fn limit(&self) -> u32 {
        let limit = self.limit_when_warm();
        if limit == 0 {
            return 0;
        }
        match self.warm_up() {
            Some((elapsed, ms)) => ((u64::from(limit) * elapsed / ms) as u32).max(1),
            None => limit,
        }
    }

    /// `max_connections`, or with `minconn` and `fullconn` a limit that follows the pool's load.
    fn limit_when_warm(&self) -> u32 {
        let (max, fullconn) = (self.max_connections(), self.shared.fullconn);
        if self.minconn == 0 || fullconn == 0 || max == 0 || self.minconn >= max {
            return max;
        }
        let load = self.shared.load();
        if load >= fullconn {
            return max;
        }
        let ramp = u64::from(load) * u64::from(max) / u64::from(fullconn);
        ramp.max(u64::from(self.minconn)).min(u64::from(max)) as u32
    }

    /// Its state or its limit has changed: those who wait may get a place now, or have to be told that
    /// there is none for them any more.
    pub(super) fn look_again(&self) {
        // Most of the time nobody waits.
        fence(Ordering::SeqCst);
        if self.shared.line.len() > 0
            && let Some(pool) = self.pool()
        {
            pool.look_again();
        }
    }

    /// Requests that wait for this server and no other.
    pub fn queued(&self) -> usize {
        self.own_queue.now()
    }

    /// The most that may wait for it (`maxqueue`); 0: any number.
    pub fn max_queued(&self) -> u32 {
        self.maxqueue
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
    pub(super) fn try_take(&self) -> Option<Held> {
        self.take().then(|| {
            let counted = self.shared.follows_load();
            if counted {
                self.shared.held.fetch_add(1, Ordering::SeqCst);
            }
            Held { counted }
        })
    }

    /// Gives the slot back, and offers it to those who wait for one.
    pub(super) fn free(self: &Arc<Self>, held: Held) {
        self.put_back(held);
        if (self.own_queue.now() > 0 || self.shared.line.any.now() > 0)
            && let Some(pool) = self.pool()
        {
            pool.offer(self);
        }
    }

    /// Gives the slot back, and tells nobody.
    pub(super) fn put_back(&self, held: Held) {
        let before = self.active.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(before > 0, "a place given back that nobody had");
        if held.counted {
            self.shared.held.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn take(&self) -> bool {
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
            match self.active.compare_exchange_weak(cur, cur + 1, Ordering::SeqCst, Relaxed) {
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
