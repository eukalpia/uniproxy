//! TCP-листенер и его пулы серверов.

use super::backend::{Backend, BackendTls};
use super::health::HealthCheck;
use super::log::{SiteLog, TcpLogging};
use super::listen::{Address, ListenOptions};
use super::proxy::{Balance, HashConfig};
use super::route::{ByName, NamedText, RuleText};
use super::server_socket::ServerSocket;
use super::timeouts::{TcpClientTimeouts, TcpTimeouts};
use super::tls::TcpTls;

/// TCP-listener: слушает порт, выбирает пул серверов для каждого соединения и проксирует поток.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpListener {
    pub listen: Address,
    /// `name`: as `track` calls the servers of the listener itself (`pool`).
    pub name: Option<String>,
    /// HAProxy `id` и `guid` этого tcp-прокси (листенер с его бэкендами по умолчанию).
    pub ident: super::Ident,
    /// Таймауты клиента: `idle`, `client`, `client_fin`.
    pub client_timeouts: TcpClientTimeouts,
    /// Клиентские правила выбора: `tls`, `acls`, `tcp_request` (HAProxy frontend).
    pub tls: Option<TcpTls>,
    /// Именованные ACL для `tcp_request` и условий маршрутов.
    pub acls: Vec<NamedText>,
    /// Правила `tcp-request` (без этого слова): `connection ...`, `session ...`, `content ...`,
    /// `inspect-delay 5s`.
    pub tcp_request: Vec<RuleText>,
    /// Правила `tcp-response content ...` и `inspect-delay`: что делать с первыми байтами сервера.
    pub tcp_response: Vec<RuleText>,
    /// Читать заголовок PROXY protocol от клиента до проксирования. По умолчанию `false`.
    pub accept_proxy: super::AcceptProxy,
    /// Максимум одновременных соединений на listener. От 1 до 10 000 000, по умолчанию 100 000.
    pub max_connections: u32,
    /// Новых соединений за секунду, пропущенных правилами `connection` (HAProxy `rate-limit
    /// sessions`). `None`: без предела.
    pub max_connections_per_second: Option<u32>,
    /// Параметры сокета слушателя (объектная форма `listen`).
    pub listen_opts: ListenOptions,
    pub logging: TcpLogging,
    /// The log settings of the listener when its `log` is an object (see `SiteLog`).
    pub log: Option<SiteLog>,
    /// Пул по умолчанию: серверы самого листенера (`to`). Выбирается, если ни один маршрут не подошёл.
    pub pool: TcpPool,
    /// Маршруты (HAProxy `use_backend ... if ...`): проверяются по порядку, первый подошедший побеждает.
    /// Имена уникальны в листенере.
    pub routes: Vec<TcpRoute>,
    /// SPOE engines attached to this TCP listener (`spoe: [engine]`, HAProxy `filter spoe`).
    pub spoe: Vec<RuleText>,
}

impl TcpListener {
    /// The default pool first, then the pools of the routes in their order.
    pub fn pools(&self) -> impl Iterator<Item = &TcpPool> + Clone {
        std::iter::once(&self.pool).chain(self.routes.iter().map(|r| &r.pool))
    }

    pub fn pools_mut(&mut self) -> impl Iterator<Item = &mut TcpPool> {
        std::iter::once(&mut self.pool).chain(self.routes.iter_mut().map(|r| &mut r.pool))
    }
}

/// What becomes of a client of a TCP listener without a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Instead {
    /// `return`: a text, which may be a log format, and the end of the connection.
    Return(RuleText),
    /// `pass`: an HTTP address of this process has it from here on: `http`, `https` or the name of one of
    /// `listen.more`.
    Pass(RuleText),
}

/// Маршрут листенера: условие и свой пул серверов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRoute {
    /// Имя маршрута (`name`): видно в статистике как `<листенер>/<имя>`.
    pub name: Option<String>,
    /// HAProxy `id` and `guid` of the route's pool, as a backend has them.
    pub ident: super::Ident,
    /// Условие `if` как `if <выражение>`, с позицией для ошибок; `None` — маршрут без условия.
    pub cond: Option<RuleText>,
    /// `use_route`: the name of another route of this listener, whose pool this one takes; or a
    /// format (`%[...]`) that gives that name for a client. A route with it has no pool of its own.
    pub use_route: Option<RuleText>,
    /// `by_name`: a name that `use_route` gives may be this route (`only`: nothing else chooses it).
    pub by_name: ByName,
    pub pool: TcpPool,
}

/// Пул серверов TCP-листенера (HAProxy backend): серверы, балансировка, проверки, закрепления,
/// таймауты к серверам, очередь.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPool {
    pub backends: Vec<Backend>,
    /// What the clients get when no server is asked. `backends` is empty then.
    pub instead: Option<Instead>,
    /// `server_state`: the file that the state of this pool's servers is read from at start.
    pub server_state: super::global::PoolState,
    /// Допустимы только `RoundRobin`, `LeastConn`, `Random`, `Source`, `First`.
    pub balance: Balance,
    /// `hash-type` and `hash-balance-factor`, read by `balance hash` and `balance rdp-cookie`.
    pub hash: HashConfig,
    pub health: HealthCheck,
    /// Таймауты к серверам: `connect`, `idle` (молчание сервера), `queue`, `server_fin`.
    pub timeouts: TcpTimeouts,
    /// Для бэкендов с `tls`.
    pub backend_tls: BackendTls,
    /// HAProxy `allbackups`: every backup server takes clients, not only the first free one.
    pub allbackups: bool,
    /// HAProxy `fullconn`: the load at which `minconn` servers reach `max_connections`. `None`:
    /// 10 % of the listener's `max_connections`, as HAProxy sets it.
    pub fullconn: Option<u32>,
    /// HAProxy `persist rdp-cookie(<name>)`: the server named by the RDP cookie of the client, by its
    /// address and port. `None`: off.
    pub persist_rdp_cookie: Option<String>,
    /// Правила `use_server` (HAProxy `use_server`): первое подходящее и доступное побеждает.
    pub use_server: Vec<super::proxy::UseServer>,
    /// `force_persist`: `if|unless <условие>`; при выполнении сервер из `use_server` и `stick` берётся
    /// даже если он недоступен.
    pub force_persist: Vec<String>,
    /// HAProxy `option persist`: сервер из `use_server` и `stick` берётся даже если он недоступен.
    pub persist: bool,
    /// HAProxy `option redispatch`: на каком повторе (см. `Proxy::redispatch`) уходить с закреплённого
    /// сервера. `None` — не уходить.
    pub redispatch: Option<i32>,
    /// Строки `stick` (без слова): `match`, `on`, `store-request`. Выбирают сервер по записи таблицы
    /// и записывают её после подключения; `store-response` для TCP не поддержан.
    pub stick: Vec<RuleText>,
    /// Повторы подключения к другим бэкендам при ошибке. От 0 до 10, по умолчанию 3.
    pub retries: u32,
    /// Клиент, закрывший свою сторону раньше, чем получил сервер, снимается с очереди (HAProxy
    /// `option abortonclose`). По умолчанию `false`: он мог сказать всё, что хотел.
    pub abort_on_close: bool,
    /// Как открываются соединения к серверам.
    pub server_socket: ServerSocket,
    /// E-mail alerts about the servers of the pool. `None`: no alerts.
    pub alerts: Option<super::mail::EmailAlerts>,
}
