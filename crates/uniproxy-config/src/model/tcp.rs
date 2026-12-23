//! TCP-листенер.

use std::net::SocketAddr;

use super::backend::{Backend, BackendTls};
use super::health::HealthCheck;
use super::log::{SiteLog, TcpLogging};
use super::listen::{Address, ListenOptions, TcpKeepAlive};
use super::proxy::Balance;
use super::route::{NamedText, RuleText};
use super::timeouts::TcpTimeouts;
use super::tls::TcpTls;

/// TCP-listener: слушает порт и проксирует поток на бэкенды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpListener {
    pub listen: Address,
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
    pub accept_proxy: bool,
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
    /// Keep-alive соединений к бэкендам (HAProxy `option srvtcpka`).
    pub server_keepalive: Option<TcpKeepAlive>,
    /// Соединения к бэкендам закрываются сбросом (HAProxy `option nolinger`, сторона сервера).
    pub server_nolinger: bool,
    /// Адрес, с которого подключаться к бэкендам (HAProxy `source`). Порт 0: любой.
    pub source: Option<SocketAddr>,
    /// TCP Fast Open при подключении к бэкендам (Linux).
    pub server_tfo: bool,
    pub logging: TcpLogging,
    /// The log settings of the listener when its `log` is an object (see `SiteLog`).
    pub log: Option<SiteLog>,
    /// E-mail alerts about the servers of the listener. `None`: no alerts.
    pub alerts: Option<super::mail::EmailAlerts>,
}
