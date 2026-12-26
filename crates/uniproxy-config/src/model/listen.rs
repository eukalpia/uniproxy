//! Адреса и параметры слушателей, PROXY protocol.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_addr::UnixAddr;

use super::route::{NamedText, RuleText};
use super::secret::Secret;
use super::site::Site;
use super::tls::AdminTls;

/// Адреса HTTP и HTTPS listener-ов. По умолчанию `:80` и `:443`, `None` — выключен (`off`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub http: Option<Address>,
    pub https: Option<Address>,
    /// HTTP/3 для сайтов с HTTPS. По умолчанию выключен.
    pub http3: Option<super::Http3Listen>,
    /// Админ-эндпоинт (`/metrics`, `/stats.json`, `/stats.csv`). По умолчанию выключен.
    pub admin: Option<Address>,
    /// TLS админ-эндпоинта (`listen.admin: {tls, client_auth}`). `None`: открытый HTTP.
    pub admin_tls: Option<AdminTls>,
    /// Имена, по которым эндпоинт можно звать сверх `localhost` и адресов (`listen.admin.names`),
    /// в нижнем регистре.
    pub admin_names: Vec<String>,
    /// Сокеты команд (`listen.command_sockets`). По умолчанию нет.
    pub command_sockets: Vec<super::CommandSocket>,
    /// Параметры сокетов `listen.http` (объектная форма). По умолчанию все не заданы.
    pub http_opts: ListenOptions,
    /// Параметры сокетов `listen.https`.
    pub https_opts: ListenOptions,
    /// Параметры сокетов `listen.admin`.
    pub admin_opts: ListenOptions,
    /// Именованные ACL для `tcp_request` и `quic_initial`.
    pub acls: Vec<NamedText>,
    /// Правила о клиенте до его первого запроса, для всех слушателей сайтов: строки HAProxy без
    /// `tcp-request` (`connection ...`, `session ...`).
    pub tcp_request: Vec<RuleText>,
    /// Правила о первом пакете клиента HTTP/3, до всякого соединения: строки HAProxy без
    /// `quic-initial`.
    pub quic_initial: Vec<RuleText>,
    /// `listen.more`: дополнительные адреса HTTP и HTTPS, у каждого свои сайты. В порядке файла.
    pub more: Vec<MoreListen>,
}

/// Один из `listen.more`: отдельный фронтенд. Его сайты пишутся как `"host@имя"`, и запрос, который
/// пришёл сюда, видит только их.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoreListen {
    /// Имя в ключах сайтов, в статистике, в журнале и в `fe_name`.
    pub name: String,
    pub address: Address,
    /// Клиенты говорят только по TLS; без него — только открытый HTTP.
    pub tls: bool,
    pub opts: ListenOptions,
    /// Именованные ACL для `tcp_request` этого адреса.
    pub acls: Vec<NamedText>,
    /// Правила о клиенте до его первого запроса. Те, что у `listen`, сюда не относятся.
    pub tcp_request: Vec<RuleText>,
}

impl Listen {
    /// Адрес, на котором стоит сайт. `None`: главные, `listen.http` и `listen.https`.
    pub fn of_site(&self, site: &Site) -> Option<&MoreListen> {
        let name = site.listener.as_ref()?;
        self.more.iter().find(|l| l.name == *name)
    }

    /// Правила о клиентах сайта до их первого запроса, и ACL для них.
    pub fn rules_before(&self, site: &Site) -> (&[RuleText], &[NamedText]) {
        self.of_site(site).map_or((&self.tcp_request, &self.acls), |l| (&l.tcp_request, &l.acls))
    }
}

/// Параметры сокета слушателя: объектная форма `listen: {http: {address: ..., backlog: ...}}`.
/// Сокетные (`backlog`, `defer_accept`, `tfo`, `mss`, `interface`, `v4v6`/`v6only`,
/// `transparent`, `save_syn`, `congestion_control`, `tcp_md5`) задаются один раз, когда мастер открывает сокет. Соединные (`keepalive`,
/// `nolinger`, `tcp_user_timeout`) применяются к каждому принятому соединению.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListenOptions {
    /// Адреса сверх первого (`address: [":80", "[::1]:8080"]`): один слушатель с общими лимитами,
    /// счётчиками и сайтами. Только у HTTP и HTTPS.
    pub also: Vec<Address>,
    /// HAProxy `bind` `id`, `name`, `label`, `guid-prefix` (см. `ListenerNames`).
    pub names: super::ListenerNames,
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
    /// Хранить заголовки первого пакета соединения (Linux `TCP_SAVE_SYN`) для `fc_saved_syn`.
    pub save_syn: Option<SaveSyn>,
    /// Алгоритм, который решает, как быстро слать (HAProxy `cc`; Linux, FreeBSD).
    pub congestion_control: Option<String>,
    /// Пароль, которым подписан каждый пакет (HAProxy `tcp-md5sig`; Linux): остальным не отвечают.
    pub tcp_md5: Option<Secret>,
    /// `TCP_USER_TIMEOUT` (Linux) для принятых соединений.
    pub tcp_user_timeout: Option<Duration>,
    /// Keep-alive принятых соединений.
    pub keepalive: Option<TcpKeepAlive>,
    /// Закрывать принятые соединения сбросом (`SO_LINGER` с нулём).
    pub nolinger: bool,
    /// Читать заголовок PROXY protocol от клиента (только HTTP и HTTPS listener).
    pub proxy_protocol: super::AcceptProxy,
    /// Соединений одновременно и новых за секунду через этот listener (только HTTP и HTTPS; у
    /// TCP-listener-а это его собственные ключи). `None`: сколько даёт `limits`.
    pub max_connections: Option<u32>,
    pub max_connections_per_second: Option<u32>,
    /// HAProxy `idle-ping`: клиент HTTP/2, который столько молчит, получает PING; без ответа соединение
    /// закрывается (только HTTP и HTTPS).
    pub idle_ping: Option<Duration>,
    /// `proto`: the only HTTP protocol the listener speaks (HAProxy `bind ... proto`). `None`: both.
    pub proto: Option<HttpProto>,
    /// `alpn`: what an HTTPS listener offers, in its order of preference (HAProxy `bind ... alpn`): `h2`, `http/1.1`,
    /// `http/1.0`. Empty (`off`): nothing is agreed on (`no-alpn`). `None`: `h2` and `http/1.1`.
    pub alpn: Option<Vec<String>>,
    /// `early_data`: a client that comes back may send a request before the handshake is over (HAProxy `allow-0rtt`; only
    /// HTTPS).
    pub early_data: bool,
    /// HAProxy `option socket-stats`: у каждого адреса слушателя своя строка в статистике.
    pub socket_stats: bool,
    /// Сетевое пространство имён, в котором открыт порт (HAProxy `namespace`; Linux).
    pub namespace: Option<String>,
    /// Права на файл unix-сокета. `None`: 0660.
    pub mode: Option<u32>,
    /// Владелец и группа файла unix-сокета: имя или номер. `None`: те, от кого открыт сокет.
    pub user: Option<String>,
    pub group: Option<String>,
}

impl ListenOptions {
    /// The first key that was written and says something only where TLS is spoken.
    pub fn of_tls(&self) -> Option<&'static str> {
        [(self.alpn.is_some(), "alpn"), (self.early_data, "early_data")].into_iter().find_map(|(is_set, name)| is_set.then_some(name))
    }

    /// Все адреса слушателя, у которого первый — `first`.
    pub fn all<'a>(&'a self, first: &'a Address) -> impl Iterator<Item = &'a Address> {
        std::iter::once(first).chain(&self.also)
    }
}

/// С какого заголовка хранить первый пакет соединения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveSyn {
    /// IP и TCP.
    Ip,
    /// Ethernet, IP и TCP.
    Ethernet,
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

/// Адрес: `:port`, `host:port`, `[v6]:port`, `unix:/путь`, `abns:имя`, `abnsz:имя`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// `:port`, все адреса.
    Any { port: u16 },
    /// Литеральный IP и порт.
    Ip(SocketAddr),
    /// Имя хоста и порт. Допустимо только для бэкендов.
    Name { host: String, port: u16 },
    /// Unix-сокет.
    Unix(UnixAddr),
}

impl Address {
    /// Порт; у unix-сокета его нет.
    pub fn port(&self) -> Option<u16> {
        match self {
            Address::Any { port } | Address::Name { port, .. } => Some(*port),
            Address::Ip(a) => Some(a.port()),
            Address::Unix(_) => None,
        }
    }

    /// Все ли это адреса машины.
    fn is_wildcard(&self) -> bool {
        match self {
            Address::Any { .. } => true,
            Address::Ip(a) => a.ip().is_unspecified(),
            _ => false,
        }
    }

    /// Не открыть ли на обоих адресах сразу: порт один, а адреса равны или один из них — все адреса
    /// машины. Unix-сокеты мешают друг другу, только если это один и тот же.
    pub fn overlaps(&self, other: &Address) -> bool {
        self == other || (self.port().is_some() && self.port() == other.port() && (self.is_wildcard() || other.is_wildcard()))
    }
}

/// Как в конфиге. У имени SRV порта нет: он придёт из записи.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Any { port } => write!(f, ":{port}"),
            Address::Ip(a) => a.fmt(f),
            Address::Name { host, port: 0 } => f.write_str(host),
            Address::Name { host, port } => write!(f, "{host}:{port}"),
            Address::Unix(a) => a.fmt(f),
        }
    }
}

/// `proto h1` or `proto h2` on a bind: the listener speaks HTTP/1.1 only (no `h2` in ALPN, and the
/// HTTP/2 preface in the clear is refused), or HTTP/2 only (anything else is refused).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpProto {
    H1,
    H2,
}
