//! TCP-листенер.

use super::backend::{Backend, BackendTls};
use super::health::HealthCheck;
use super::log::{SiteLog, TcpLogging};
use super::listen::{Address, ListenOptions};
use super::proxy::Balance;
use super::route::{NamedText, RuleText};
use super::server_socket::ServerSocket;
use super::timeouts::TcpTimeouts;
use super::tls::TcpTls;

/// TCP-listener: слушает порт и проксирует поток на бэкенды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpListener {
    pub listen: Address,
    /// HAProxy `id` и `guid` этого tcp-прокси (листенер с его бэкендами).
    pub ident: super::Ident,
    pub backends: Vec<Backend>,
    /// Допустимы только `RoundRobin`, `LeastConn`, `Random`, `Source`, `First`.
    pub balance: Balance,
    pub health: HealthCheck,
    pub timeouts: TcpTimeouts,
    /// `None`: поток клиента идёт к серверам как есть.
    pub tls: Option<TcpTls>,
    /// Для бэкендов с `tls`.
    pub backend_tls: BackendTls,
    /// Именованные ACL для `tcp_request`.
    pub acls: Vec<NamedText>,
    /// Правила `tcp-request` (без этого слова): `connection ...`, `session ...`, `content ...`,
    /// `inspect-delay 5s`.
    pub tcp_request: Vec<RuleText>,
    /// Читать заголовок PROXY protocol от клиента до проксирования. По умолчанию `false`.
    pub accept_proxy: super::AcceptProxy,
    /// Максимум одновременных соединений на listener. От 1 до 10 000 000, по умолчанию 100 000.
    pub max_connections: u32,
    /// Новых соединений за секунду, пропущенных правилами `connection` (HAProxy `rate-limit
    /// sessions`). `None`: без предела.
    pub max_connections_per_second: Option<u32>,
    /// Повторы подключения к другим бэкендам при ошибке. От 0 до 10, по умолчанию 3.
    pub retries: u32,
    /// Клиент, закрывший свою сторону раньше, чем получил сервер, снимается с очереди (HAProxy
    /// `option abortonclose`). По умолчанию `false`: он мог сказать всё, что хотел.
    pub abort_on_close: bool,
    /// Параметры сокета слушателя (объектная форма `listen`).
    pub listen_opts: ListenOptions,
    /// Как открываются соединения к серверам.
    pub server_socket: ServerSocket,
    pub logging: TcpLogging,
    /// The log settings of the listener when its `log` is an object (see `SiteLog`).
    pub log: Option<SiteLog>,
    /// E-mail alerts about the servers of the listener. `None`: no alerts.
    pub alerts: Option<super::mail::EmailAlerts>,
}
