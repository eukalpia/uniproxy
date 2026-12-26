//! Бэкенд и его TLS.

use std::path::PathBuf;
use std::time::Duration;

use uniproxy_tls::TlsVersion;

use super::listen::{Address, ProxyProtocol};
use super::{IpFamily, IpNet};
use super::server_socket::ServerSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    pub addr: Address,
    /// Вес от 1 до 256, по умолчанию 1.
    pub weight: u16,
    /// Резервный бэкенд: берётся только если основные недоступны. По умолчанию `false`.
    pub backup: bool,
    /// Сколько соединений одновременно отдаётся этому бэкенду (HAProxy `maxconn`).
    /// Сверх — запрос ждёт в очереди маршрута до `timeouts.queue`. `None` — без лимита.
    pub max_connections: Option<u32>,
    /// Говорить с бэкендом по TLS (`https://host` или `tls: true`). По умолчанию `false`.
    pub tls: bool,
    /// `tls: { … }`: как, если не так, как говорит `backend_tls` маршрута.
    pub own_tls: Option<Box<BackendTls>>,
    /// `socket: { … }`: как открывать соединения к нему, если не так, как говорит `server_socket`
    /// маршрута.
    pub own_socket: Option<Box<ServerSocket>>,
    /// Speak HTTP/2 to the server: `h2c://host:port` in the clear, `h2://host` over TLS (there
    /// a server that only knows HTTP/1.1 gets that), or `http2: true`.
    pub http2: bool,
    /// `uwsgi://` or `scgi://`: it is an application that speaks this and not HTTP.
    pub app: Option<super::AppScheme>,
    /// `websocket: h1`: a WebSocket never goes to it as a stream of HTTP/2 (HAProxy `ws h1`).
    /// Otherwise it does when the server says that it takes it (RFC 8441).
    pub websocket_h1: bool,
    /// HAProxy `slowstart`: после возврата в строй вес растёт от нуля до полного за это время.
    pub slowstart: Option<Duration>,
    /// The persistence-cookie value of this server: derived, off, or named (`cookie:`).
    pub cookie: ServerCookie,
    /// Имя сервера для `use_server` (`name: <имя>`). Уникально в бэкендах маршрута.
    pub name: Option<String>,
    /// `minconn`: при `fullconn` лимит соединений плавно растёт от этого до `max_connections`.
    pub minconn: Option<u32>,
    /// How many servers the name stands for.
    pub replicas: Replicas,
    /// `resolve`: what it wants of the addresses of its name itself. `None`: nothing.
    pub resolve: Option<Box<ServerResolve>>,
    /// PROXY protocol header sent first on every new connection to this server (HAProxy
    /// `send-proxy`, `send-proxy-v2`). Its addresses are those of the client whose request opens
    /// the connection.
    pub send_proxy: ProxyProtocol,
    /// `proxy_v2`: what that header says besides the addresses. Only with version 2.
    pub proxy_v2: Option<super::ProxyV2>,
    /// Starts in maintenance: no traffic until `enable server` (HAProxy `disabled`).
    pub disabled: bool,
    /// The state of this server comes from another one (HAProxy `track`); it runs no checks.
    pub track: Option<Track>,
    /// `check`: this server's check port and address (see [`ServerCheck`]); `None`: the route's.
    pub check: Option<crate::model::ServerCheck>,
    /// HAProxy `maxqueue`: how many of its own clients (a cookie, a stick table, `use_server`) may
    /// wait for it when it is full; the others go to another server. 0: any number.
    pub maxqueue: u32,
    /// `on_marked_down: shutdown-sessions`: its sessions end when it goes down or into maintenance.
    pub shutdown_when_down: bool,
    /// `on_marked_up: shutdown-backup-sessions`: the sessions of the backup servers end when it is
    /// back.
    pub shutdown_backups_when_up: bool,
    /// HAProxy `max-reuse`: a connection to it carries at most this many requests after the first
    /// one, then it is closed. `None`: no limit. 0: no keep-alive.
    pub max_reuse: Option<u32>,
    /// HAProxy `pool-max-conn`: how many idle connections to it all threads keep together. `None`: as
    /// the route has it; `Some(None)`: no limit.
    pub pool_max_conn: Option<Option<u32>>,
    /// HAProxy `pool-purge-delay`: how long one may be idle. `None`: as the route has it.
    pub pool_purge_delay: Option<Duration>,
    /// `non_stick` (HAProxy `non-stick`): no stick entry is written for a request that it served.
    pub non_stick: bool,
    /// `redirect` (HAProxy `redir`): GET and HEAD are not passed to the server. The client is sent to
    /// this address, with the path of the request after it.
    pub redirect: Option<String>,
    /// HAProxy `strict-maxconn`: `max_connections` is the limit of its connections, those that wait for
    /// a request included, and not of the requests alone.
    pub strict_max_connections: bool,
    /// HAProxy `idle-ping`: a server of HTTP/2 that has said nothing for so long is asked whether it is
    /// there, and its connection is closed if it does not answer.
    pub idle_ping: Option<Duration>,
    /// HAProxy `pool-conn-name`: a format; only requests that give the same share connections.
    pub pool_name: Option<String>,
    /// HAProxy `id`: the number of this server in its route, unique there. Written or automatic
    /// (the next free number in order), given by the decoder; 0 only before the check.
    pub id: u32,
    /// Line and column of `id:` when it is written; `None` when the number is automatic.
    pub id_at: Option<(usize, usize)>,
    /// HAProxy `guid`: a name unique among the servers of the configuration (routes and listeners
    /// do not take part yet).
    pub guid: Option<Guid>,
}

/// `guid: <значение>` сервера: где записано, чтобы сообщить о повторе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guid {
    pub value: String,
    pub line: usize,
    pub col: usize,
}

/// `track: [<маршрут>/]<имя сервера>`: whose state this server takes. Without a route, the server is
/// looked for in the same route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    pub route: Option<String>,
    pub server: String,
    pub line: usize,
    pub col: usize,
}

/// HAProxy `resolve-prefer`, `resolve-net` and `resolve-opts` of a server. What is `None` is as the block `dns`
/// has it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerResolve {
    pub prefer: Option<IpFamily>,
    pub networks: Option<Vec<IpNet>>,
    /// The weights of SRV records are not taken.
    pub ignore_weight: bool,
    pub distinct: Distinct,
    /// Those of the same list and name that are to have other addresses, itself included: their ports, and
    /// whether each may share. In the order of the list; empty unless `distinct` says something.
    pub apart: Vec<(u16, bool)>,
}

/// Whether servers of the same name in one list have different addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Distinct {
    /// Each has the first address, and the others for when that does not answer.
    #[default]
    No,
    /// As long as there are enough of them (HAProxy `allow-dup-ip`).
    Prefer,
    /// Always: who gets none has no address (HAProxy `prevent-dup-ip`).
    Always,
}

/// How many servers stand behind the name of a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replicas {
    /// One. If the name has several addresses, the others are for when the first does not answer.
    One,
    /// One for each address of the name, as many as this at most (`replicas`).
    Addresses(u16),
    /// One for each SRV record of the name, as many as this at most: the address begins with an
    /// underscore and has no port (`_http._tcp.app.consul`).
    Records(u16),
}

impl Replicas {
    /// Places for servers.
    pub fn count(self) -> usize {
        match self {
            Replicas::One => 1,
            Replicas::Addresses(n) | Replicas::Records(n) => usize::from(n),
        }
    }
}

impl Backend {
    /// Бэкенд с адресом и значениями по умолчанию.
    pub fn new(addr: Address) -> Self {
        Backend {
            addr,
            weight: 1,
            backup: false,
            max_connections: None,
            tls: false,
            own_tls: None,
            own_socket: None,
            http2: false,
            app: None,
            websocket_h1: false,
            slowstart: None,
            cookie: ServerCookie::Derived,
            name: None,
            minconn: None,
            replicas: Replicas::One,
            resolve: None,
            send_proxy: ProxyProtocol::Off,
            proxy_v2: None,
            disabled: false,
            track: None,
            check: None,
            maxqueue: 0,
            shutdown_when_down: false,
            shutdown_backups_when_up: false,
            max_reuse: None,
            pool_max_conn: None,
            pool_purge_delay: None,
            strict_max_connections: false,
            non_stick: false,
            redirect: None,
            idle_ping: None,
            pool_name: None,
            id: 0,
            id_at: None,
            guid: None,
        }
    }

    /// How to speak TLS to it on a route with these `backend_tls`.
    pub fn tls_as<'a>(&'a self, route: &'a BackendTls) -> &'a BackendTls {
        self.own_tls.as_deref().unwrap_or(route)
    }

    /// How to connect to it on a route with this `server_socket`.
    pub fn socket_as<'a>(&'a self, route: &'a ServerSocket) -> &'a ServerSocket {
        self.own_socket.as_deref().unwrap_or(route)
    }
}

/// Как проверять TLS бэкендов и каким TLS разговаривать (`backend_tls`). По умолчанию: проверять
/// по корням Mozilla, SNI — имя хоста бэкенда, TLS 1.2–1.3 со всеми наборами rustls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackendTls {
    /// Проверять сертификат и имя. `false` только для тестовых стендов.
    pub verify: bool,
    /// PEM с доверенными CA вместо корней Mozilla (частная PKI).
    pub ca: Option<PathBuf>,
    /// Имя для SNI и проверки сертификата вместо имени из адреса.
    pub sni: Option<Sni>,
    /// Имя, которое должен носить сертификат сервера, вместо SNI (`verify_host`).
    pub verify_host: Option<String>,
    /// PEM со списками отзыва (`crl`) для сертификата сервера.
    pub crl: Option<PathBuf>,
    /// Клиентский сертификат, который мы показываем серверу (`cert`, PEM).
    pub cert: Option<PathBuf>,
    /// Ключ к `cert` (`key`, PEM).
    pub key: Option<PathBuf>,
    /// Наименьшая версия TLS (`min_version`). По умолчанию `1.2`.
    pub min_version: TlsVersion,
    /// Наибольшая версия TLS (`max_version`). По умолчанию `1.3`.
    pub max_version: TlsVersion,
    /// Наборы шифров (`cipher_suites`). Пусто — все.
    pub cipher_suites: Vec<String>,
    /// Кривые (`curves`). Пусто — все.
    pub curves: Vec<String>,
    /// Алгоритмы подписи, которые принимаем от сервера (`sigalgs`). Пусто — все.
    pub sigalgs: Vec<String>,
    /// Алгоритмы подписи, которыми подписываем наш клиентский сертификат (`client_sigalgs`). Пусто — все.
    pub client_sigalgs: Vec<String>,
    /// Возобновлять сессии TLS с сервером (`session_reuse`). `false` — каждое соединение
    /// делает полное рукопожатие (HAProxy `no-ssl-reuse`).
    pub session_reuse: bool,
    /// Безопасный запрос может уйти серверу вместе с первым сообщением рукопожатия (`early_data`, HAProxy `allow-0rtt`).
    pub early_data: bool,
}

impl Default for BackendTls {
    fn default() -> Self {
        BackendTls {
            verify: true,
            ca: None,
            sni: None,
            verify_host: None,
            crl: None,
            cert: None,
            key: None,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            sigalgs: Vec::new(),
            client_sigalgs: Vec::new(),
            session_reuse: true,
            early_data: false,
        }
    }
}

/// Имя сервера для TLS (`backend_tls.sni`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Sni {
    Name(String),
    /// Формат с `%[…]`: у каждого запроса или TCP-клиента имя своё. Если имени не вышло, берётся
    /// имя из адреса.
    Format(String),
}

/// The persistence-cookie value of a server of a route that has `cookie:`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ServerCookie {
    /// No `cookie:` key: an id derived from the server's address, the same between starts. While the
    /// route has dynamic cookies, the server's own is the dynamic one.
    #[default]
    Derived,
    /// `cookie: off` written without quotes: the server has no cookie, as HAProxy's server without
    /// `cookie`. Its answers remove the client's cookie; rewrite and prefix leave it alone.
    Off,
    /// `cookie: <value>`: the value the server is named by.
    Named(String),
}
