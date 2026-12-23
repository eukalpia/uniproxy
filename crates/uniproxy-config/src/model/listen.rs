//! Адреса и параметры слушателей, PROXY protocol.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use super::tls::AdminTls;

/// Адреса HTTP и HTTPS listener-ов. По умолчанию `:80` и `:443`, `None` — выключен (`off`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub http: Option<Address>,
    pub https: Option<Address>,
    /// Админ-эндпоинт (`/metrics`, `/stats.json`, `/stats.csv`). По умолчанию выключен.
    pub admin: Option<Address>,
    /// TLS админ-эндпоинта (`listen.admin: {tls, client_auth}`). `None`: открытый HTTP.
    pub admin_tls: Option<AdminTls>,
    /// Параметры сокетов `listen.http` (объектная форма). По умолчанию все не заданы.
    pub http_opts: ListenOptions,
    /// Параметры сокетов `listen.https`.
    pub https_opts: ListenOptions,
    /// Параметры сокетов `listen.admin`.
    pub admin_opts: ListenOptions,
}

/// Параметры сокета слушателя: объектная форма `listen: {http: {address: ..., backlog: ...}}`.
/// Сокетные (`backlog`, `defer_accept`, `tfo`, `mss`, `interface`, `v4v6`/`v6only`,
/// `transparent`) задаются один раз, когда мастер открывает сокет. Соединные (`keepalive`,
/// `nolinger`, `tcp_user_timeout`) применяются к каждому принятому соединению.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListenOptions {
    /// Очередь `listen(2)`, от 1 до 65535. `None`: 1024.
    pub backlog: Option<u32>,
    /// Linux `TCP_DEFER_ACCEPT`: принимать только когда пришли данные.
    pub defer_accept: bool,
    /// TCP Fast Open на слушающем сокете.
    pub tfo: bool,
    /// `TCP_MAXSEG` слушающего сокета (Linux), от 88 до 65535.
    pub mss: Option<u32>,
    /// Интерфейс (`SO_BINDTODEVICE`, Linux).
    pub interface: Option<String>,
    /// IPv4 и IPv6 на одном сокете (`IPV6_V6ONLY` выключен).
    pub v4v6: bool,
    /// Только IPv6 (по умолчанию для IPv6-адресов и так включено).
    pub v6only: bool,
    /// `IP_TRANSPARENT` (Linux, нужен CAP_NET_ADMIN).
    pub transparent: bool,
    /// `TCP_USER_TIMEOUT` (Linux) для принятых соединений.
    pub tcp_user_timeout: Option<Duration>,
    /// Keep-alive принятых соединений.
    pub keepalive: Option<TcpKeepAlive>,
    /// Закрывать принятые соединения сбросом (`SO_LINGER` с нулём).
    pub nolinger: bool,
    /// Читать заголовок PROXY protocol от клиента (только HTTP и HTTPS listener).
    pub proxy_protocol: bool,
}

/// Keep-alive TCP: что и как часто проверять. Незаданные поля — значения ОС.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpKeepAlive {
    /// Простой до первой проверки (`TCP_KEEPIDLE`, на macOS `TCP_KEEPALIVE`).
    pub idle: Option<Duration>,
    /// Пауза между проверками (`TCP_KEEPINTVL`).
    pub interval: Option<Duration>,
    /// Сколько проверок без ответа до разрыва (`TCP_KEEPCNT`), от 1 до 100.
    pub count: Option<u32>,
}

/// Версия заголовка PROXY protocol, который отправляется бэкенду.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Off,
    V1,
    V2,
}

/// Адрес: `:port`, `host:port`, `[v6]:port`, `unix:/путь`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// `:port`, все адреса.
    Any { port: u16 },
    /// Литеральный IP и порт.
    Ip(SocketAddr),
    /// Имя хоста и порт. Допустимо только для бэкендов.
    Name { host: String, port: u16 },
    /// Unix-сокет.
    Unix(PathBuf),
}
