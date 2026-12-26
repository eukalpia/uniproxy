//! Прокси маршрута: бэкенды, балансировка, повторы, `use_server`.

use std::time::Duration;

use super::backend::{Backend, BackendTls};
use super::ident::Ident;
use super::cookie::CookiePersist;
use super::fastcgi::FastcgiUse;
use super::files::Files;
use super::mail::EmailAlerts;
use super::health::HealthCheck;
use super::route::RuleText;
use super::server_socket::ServerSocket;
use super::timeouts::Timeouts;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// HAProxy `id` и `guid` маршрута.
    pub ident: super::Ident,
    /// Список бэкендов. Пустой только у маршрута с `files`: он отдаёт одни файлы.
    pub backends: Vec<Backend>,
    /// По умолчанию `RoundRobin`.
    pub balance: Balance,
    /// `hash`: how `balance source|uri|url_param|hdr` picks a server (HAProxy `hash-type`, `hash-balance-factor`).
    pub hash: HashConfig,
    pub health: HealthCheck,
    pub timeouts: Timeouts,
    pub backend_tls: BackendTls,
    /// Как открываются соединения к серверам.
    pub server_socket: ServerSocket,
    /// Постоянство по cookie (HAProxy `cookie <имя> insert ...`). `None` — выключено.
    pub cookie: Option<CookiePersist>,
    /// Повторы при ошибке подключения к другому бэкенду (HAProxy `retries`). По умолчанию 3.
    pub retries: u32,
    /// Какие отказы повторять (HAProxy `retry-on`). По умолчанию только `conn-failure`.
    pub retry_on: RetryOn,
    /// HAProxy `option redispatch`: `None` — выключено (по умолчанию). `Some(n)` — на повторе
    /// номер k (считая от 1) запрос может уйти с сервера, который называет cookie: при
    /// `n > 0` когда `k % n == 0`; при `n < 0` когда `k % (retries + 1 + n) == 0` (-1: последний
    /// повтор). `0` в конфиге — то же, что выключено.
    pub redispatch: Option<i32>,
    /// Правила `use_server`, по порядку; первое подходящее и доступное побеждает.
    pub use_server: Vec<UseServer>,
    /// `allbackups`: использовать все резервные серверы, а не только первый доступный.
    pub allbackups: bool,
    /// `abort_on_close`: клиент HTTP/1, закрывший соединение до ответа, забирает свой запрос с
    /// собой: из очереди и от сервера (HAProxy `option abortonclose`). По умолчанию `true`.
    pub abort_on_close: bool,
    /// `prefer_last_server`: клиент, который уже был на сервере, идёт на него снова, если тот может.
    pub prefer_last_server: bool,
    /// `fullconn`: число соединений бэкенда, при котором `minconn` сравнивается с `max_connections`.
    pub fullconn: Option<u32>,
    /// `pool_max_conn`: сколько простаивающих соединений держать на сервер; `None` — без лимита.
    pub pool_max_conn: Option<u32>,
    /// `pool_purge_delay`: сколько простаивающее соединение может ждать повторного использования;
    /// `None` — по умолчанию (как `keepalive`).
    pub pool_purge_delay: Option<Duration>,
    /// `max_keep_alive_queue`: how many requests may wait for a server that a client connection
    /// went to before (HAProxy `max-keep-alive-queue`); `None`: no limit. 0: none may wait.
    pub max_keep_alive_queue: Option<u32>,
    /// `server_state`: the file that the state of this route's servers is read from at start.
    pub server_state: super::global::PoolState,
    /// `checkcache`: a response that sets a cookie and could be cached is not sent (`option checkcache`).
    pub checkcache: bool,
    /// `force_persist`: `if|unless <условие>`; при выполнении cookie-сервер берётся даже если он недоступен.
    pub force_persist: Vec<String>,
    /// `ignore_persist`: `if|unless <условие>`; при выполнении cookie игнорируется.
    pub ignore_persist: Vec<String>,
    /// `be_unpublished`: маршрут стартует снятым с публикации (HAProxy `be-unpublished`): запросы
    /// на него не выбираются, пока `publish backend` не вернёт его. После перезагрузки снова снят.
    pub be_unpublished: bool,
    /// `force_be_switch`: `if|unless <условие>`; пока условие выполнено, снятый с публикации маршрут
    /// принимает запросы (HAProxy `force-be-switch`).
    pub force_be_switch: Vec<String>,
    /// HAProxy `option persist`: запрос с cookie идёт на её сервер, даже если тот недоступен
    /// (down или maint). По умолчанию `false`.
    pub persist: bool,
    /// Строки `stick:` (HAProxy `stick match|on|store-request|store-response`, без слова
    /// `stick`), по порядку.
    pub stick: Vec<RuleText>,
    /// `fastcgi`: the route's servers speak FastCGI with this application (HAProxy `use-fcgi-app`
    /// with `proto fcgi`), or uwsgi or SCGI, as the scheme of `to` says. `None`: HTTP.
    pub fastcgi: Option<FastcgiUse>,
    /// `files`: what is found on the disk is not asked of the servers. `None`: nothing is looked for.
    pub files: Option<Files>,
    /// E-mail alerts about the servers of this route. `None`: no alerts.
    pub alerts: Option<EmailAlerts>,
}

impl Proxy {
    /// Прокси на `backends` со значениями по умолчанию.
    pub fn new(backends: Vec<Backend>) -> Self {
        Proxy {
            ident: Ident::default(),
            backends,
            balance: Balance::RoundRobin,
            hash: HashConfig::default(),
            health: HealthCheck::default(),
            timeouts: Timeouts::default(),
            backend_tls: BackendTls::default(),
            server_socket: ServerSocket::default(),
            cookie: None,
            retries: 3,
            retry_on: RetryOn::default(),
            redispatch: None,
            use_server: Vec::new(),
            allbackups: false,
            abort_on_close: true,
            prefer_last_server: false,
            fullconn: None,
            pool_max_conn: None,
            pool_purge_delay: None,
            max_keep_alive_queue: None,
            server_state: super::global::PoolState::Global,
            checkcache: false,
            force_persist: Vec::new(),
            ignore_persist: Vec::new(),
            be_unpublished: false,
            force_be_switch: Vec::new(),
            persist: false,
            stick: Vec::new(),
            fastcgi: None,
            files: None,
            alerts: None,
        }
    }
}

/// Какие отказы повторяются (HAProxy `retry-on`). Ключевые слова и коды статусов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryOn {
    /// Соединение или TLS-рукопожатие не удалось, запрос не ушёл.
    pub conn_failure: bool,
    /// Сервер закрыл соединение после отправки запроса и ничего не ответил.
    pub empty_response: bool,
    /// То же, но только для запросов, которые ничего не меняют: GET, HEAD, OPTIONS, TRACE.
    pub safe_empty_response: bool,
    /// Ответ не похож на HTTP-ответ.
    pub junk_response: bool,
    /// Сервер не ответил за таймаут запроса.
    pub response_timeout: bool,
    /// Ранние данные (0-RTT) отвергнуты сервером.
    pub zero_rtt_rejected: bool,
    /// Коды статуса из списка HAProxy: 401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504.
    pub statuses: Vec<u16>,
}

impl Default for RetryOn {
    fn default() -> Self {
        RetryOn {
            conn_failure: true,
            empty_response: false,
            safe_empty_response: true,
            junk_response: false,
            response_timeout: false,
            zero_rtt_rejected: false,
            statuses: Vec::new(),
        }
    }
}

/// `use_server: ["имя [if|unless <условие>]"]`: направить запрос на сервер по имени (HAProxy
/// `use-server <сервер> if|unless <условие>`). Условие — ACL из `acls:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseServer {
    /// Имя бэкенда (`name:`) или формат, который его даёт (`%[req.hdr(x-server)]`).
    pub server: String,
    /// `if ...` или `unless ...`; `None` — без условия.
    pub cond: Option<String>,
}

impl UseServer {
    /// Имя известно только с запросом. Знака `%` в именах серверов не бывает.
    pub fn by_format(&self) -> bool {
        self.server.contains('%')
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Balance {
    RoundRobin,
    LeastConn,
    /// `random`: взвешенный случайный выбор.
    Random,
    /// `random draws N`: наименее загруженный из N случайных серверов (power of N choices).
    RandomDraws(u32),
    Source,
    /// `uri [len N] [depth N] [whole] [path-only]`.
    Uri(UriOpts),
    /// `header:<имя>` или `hdr(<имя>)`, имя в нижнем регистре.
    Header(String),
    /// `hdr(<имя>) use_domain_only`: ключ — домен значения заголовка.
    HeaderDomain(String),
    /// `url_param:<имя>`: значение параметра строки запроса.
    UrlParam(String),
    First,
    /// `static-rr`: round robin with the weights as they were set (HAProxy `static-rr`).
    StaticRr,
    /// `rdp-cookie[(<имя>)]`, TCP only: the server named by the RDP cookie decides; the cookie's
    /// value is hashed. Without a name the cookie is `mstshash`.
    RdpCookie(String),
    /// `hash <выражение>`, TCP only: the sample expression is hashed and that picks the server.
    Hash(String),
}

/// Параметры `balance uri` (HAProxy `uri len`, `depth`, `whole`, `path-only`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UriOpts {
    /// Ключ обрывается на N байтах.
    pub len: Option<usize>,
    /// Ключ обрывается перед (N+1)-м `/`.
    pub depth: Option<usize>,
    /// Строка запроса входит в ключ.
    pub whole: bool,
    /// Ключ — только путь, без схемы и authority.
    pub path_only: bool,
}

/// `hash`: как хеширующий балансировщик выбирает сервер (HAProxy `hash-type`, `hash-balance-factor`).
/// Читается при `balance source|uri|url_param|hdr`; для остальных алгоритмов не используется.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashConfig {
    pub method: HashMethod,
    pub function: HashFunction,
    /// HAProxy modifier `avalanche`: every bit of the hash depends on every bit of the function's
    /// result. On, unless the key is a number that is taken as it is (`function: none`).
    pub avalanche: bool,
    /// `balance_factor`: процент от средней нагрузки; `None` — выключено (`0` в конфиге).
    pub balance_factor: Option<u32>,
    /// `key`: what a server's points of the `consistent` ring are made of (HAProxy `hash-key`).
    pub key: NodeKey,
    /// `affinity` (HAProxy `hash-preserve-affinity`).
    pub affinity: Affinity,
}

/// Whether a key stays with its server while that one is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Affinity {
    /// No: a server that is full is passed over. Our default.
    #[default]
    MaxConn,
    /// It waits in the queue of its server, whatever the length of that. HAProxy's default.
    Always,
    /// It does, unless as many wait there as may (`maxqueue` of the server).
    MaxQueue,
}

/// `hash.key` of `method: consistent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeKey {
    /// The address as the configuration writes it: our default.
    #[default]
    Name,
    /// `id`, `id32`, `guid`, `addr`, `addr-port` place the servers as HAProxy does.
    Id,
    Id32,
    /// The `guid`; a server without one is keyed by `id`.
    Guid,
    Addr,
    AddrPort,
}

impl Default for HashConfig {
    fn default() -> Self {
        HashConfig { method: HashMethod::default(), function: HashFunction::default(), avalanche: true, balance_factor: None, key: NodeKey::Name, affinity: Affinity::MaxConn }
    }
}

/// Метод выбора сервера по хешу (`hash-type <метод>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashMethod {
    /// Взвешенный rendezvous: наш выбор по умолчанию.
    #[default]
    Rendezvous,
    /// HAProxy `map-based`.
    MapBased,
    /// HAProxy `consistent`.
    Consistent,
}

/// Хеш-функция (`hash-type <метод> <функция>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashFunction {
    /// HAProxy's default. Similar short keys get similar values.
    Sdbm,
    Djb2,
    /// Ours: spreads well.
    #[default]
    Wt6,
    Crc32,
    /// `none`: ключ читается как десятичное число.
    None,
}
