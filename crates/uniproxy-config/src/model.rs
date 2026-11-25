//! Канонический типизированный конфиг.
//!
//! Всё, что здесь лежит, уже нормализовано: сокращения раскрыты, значения по
//! умолчанию подставлены явно. Поля не `Option` там, где у значения есть
//! умолчание; `Option` означает «отсутствие» (например, нет ограничения частоты).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Полный конфиг после разбора и проверки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: Listen,
    pub tls: GlobalTls,
    pub log: LogConfig,
    pub limits: Limits,
    /// Сайты в порядке объявления в файле.
    pub sites: Vec<Site>,
    /// TCP-listener-ы в порядке объявления в файле.
    pub tcp: Vec<TcpListener>,
    /// Списки пользователей для `http_auth(<список>)` и `http-request auth` (HAProxy 3.4).
    pub userlists: Vec<UserlistDef>,
    /// От чьего имени работать после открытия портов (HAProxy `user`, `group`, `chroot`).
    pub run: RunAs,
    /// Runtime API на админ-эндпоинте.
    pub api: ApiConfig,
    /// Stick-таблицы (HAProxy `stick-table`), общие для всех сайтов.
    pub stick_tables: Vec<StickTableDef>,
}

/// `stick_tables: { <имя>: { type, len, size, expire, store } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickTableDef {
    pub name: String,
    /// `ip`, `ipv6`, `integer`, `string`, `binary`.
    pub key_type: String,
    /// Длина ключа для `string`/`binary` (по умолчанию 32).
    pub len: Option<u32>,
    /// Наибольшее число записей.
    pub size: u64,
    /// Сколько живёт запись без обращений.
    pub expire: Duration,
    /// Хранимые данные: `conn_cur`, `http_req_rate(10s)`, `gpc0`, `gpc(3)` ...
    pub store: Vec<String>,
    pub file: String,
    pub line: usize,
}

/// `api: { token }`. Без токена API только читает (`show ...`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiConfig {
    /// Токен (`Authorization: Bearer ...`) для команд, меняющих состояние. Значение
    /// `env:ИМЯ` читается из переменной окружения при загрузке.
    pub token: Option<String>,
}

/// Сколько ждать соединения после сигнала остановки, если не задано (`run.hard_stop_after`).
pub const DEFAULT_HARD_STOP_AFTER: Duration = Duration::from_secs(30);

/// `run: { user, group, chroot, pidfile, hard_stop_after, cpu_map }`. Всё необязательно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAs {
    pub user: Option<String>,
    pub group: Option<String>,
    pub chroot: Option<PathBuf>,
    /// Абсолютный путь к файлу с pid мастера: пишется при старте, удаляется при выходе.
    pub pidfile: Option<PathBuf>,
    /// Сколько ждать завершения соединений после SIGTERM/SIGINT, прежде чем выйти. По умолчанию 30 с.
    pub hard_stop_after: Duration,
    /// Привязка потоков к CPU.
    pub cpu_map: CpuMap,
}

impl Default for RunAs {
    fn default() -> Self {
        RunAs {
            user: None,
            group: None,
            chroot: None,
            pidfile: None,
            hard_stop_after: DEFAULT_HARD_STOP_AFTER,
            cpu_map: CpuMap::Off,
        }
    }
}

/// `run.cpu_map`: `auto` привязывает поток runtime с индексом i к i-му разрешённому процессу CPU
/// (только Linux; в других ОС игнорируется).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CpuMap {
    #[default]
    Off,
    Auto,
}

/// Наименьшая версия TLS, которую принимает сервер (`tls.min_version`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MinTlsVersion {
    #[default]
    Tls12,
    Tls13,
}

/// Список пользователей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserlistDef {
    pub name: String,
    pub users: Vec<UserDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDef {
    pub name: String,
    /// Хеш crypt(3) (`$6$…`, `$5$…`, `$2b$…`) или открытый пароль (`insecure_password`).
    pub password: UserPassword,
    pub groups: Vec<String>,
    /// Где пользователь объявлен (для сообщений об ошибках хеша).
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserPassword {
    Hash(String),
    Insecure(String),
}

/// Адреса HTTP и HTTPS listener-ов. По умолчанию `:80` и `:443`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub http: Address,
    pub https: Address,
    /// Админ-эндпоинт (`/metrics`, `/stats.json`, `/stats.csv`). По умолчанию выключен.
    pub admin: Option<Address>,
}

/// Глобальные настройки TLS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlobalTls {
    /// Почта для ACME. Пока не задана, автоматический HTTPS работает без неё.
    pub acme_email: Option<String>,
    /// Адрес каталога ACME. `None` — Let's Encrypt (боевой).
    pub acme_ca: Option<String>,
    /// Каталог для аккаунта и сертификатов ACME. `None` — значение по умолчанию бинарника.
    pub storage: Option<std::path::PathBuf>,
    /// Наименьшая версия TLS у сайтов и TLS-листенера. По умолчанию `1.2`.
    pub min_version: MinTlsVersion,
}

/// Журнал доступа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub access: AccessLog,
    pub format: LogFormat,
    /// `tag`: the syslog tag of every line sent to `targets`. Default `uniproxy`.
    pub tag: String,
    /// `targets`: syslog directives (HAProxy `log` syntax without the keyword), in the order
    /// written. Each access line goes to every target. The text is validated at load time.
    pub targets: Vec<RuleText>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessLog {
    Stdout,
    Stderr,
    Off,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFormat {
    Default,
    Json,
    /// Формат HAProxy `log-format` (8.2.6): `httplog`, `clf` или строка с `%`-псевдонимами.
    Haproxy(String),
}

/// Ограничения размеров.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Максимальный размер заголовков запроса. По умолчанию 16k.
    pub max_header: ByteSize,
    /// Максимальный размер тела запроса. `None` значит без ограничения.
    pub max_body: Option<ByteSize>,
    /// Одновременных клиентских HTTP/HTTPS-соединений на процесс. По умолчанию 100 000.
    pub max_connections: u32,
    /// Одновременно сжимаемых ответов на процесс (у каждого ~300 КиБ состояния). Сверх —
    /// ответ уходит без сжатия. По умолчанию 256.
    pub max_compressions: u32,
}

/// Размер в байтах (`16k` = 16·1024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

/// Сайт: хост (возможно, с `*.`) и его маршруты.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Имя хоста в нижнем регистре, например `example.com` или `*.example.com`.
    pub host: String,
    /// По умолчанию `Auto`.
    pub tls: TlsMode,
    /// Ограничение частоты запросов. `None` значит без ограничения.
    pub rate_limit: Option<RateLimit>,
    /// Маршруты в порядке объявления. Короткая форма `to:` даёт один маршрут `/*`.
    pub routes: Vec<Route>,
    /// Что делать с запросами по обычному HTTP, когда у сайта есть HTTPS. По умолчанию `Redirect`.
    pub http: HttpMode,
    /// Заголовки ответа для всех маршрутов сайта (например, HSTS). Применяются до правил маршрута.
    pub response_headers: HeaderRules,
    /// Именованные ACL сайта в синтаксисе HAProxy: имя → `criterion [flags] [patterns]`.
    pub acls: Vec<NamedText>,
    /// Правила `http-request` сайта (синтаксис HAProxy), до правил маршрута.
    pub http_request: Vec<RuleText>,
    /// Правила `http-response` сайта, после правил маршрута.
    pub http_response: Vec<RuleText>,
    /// Сжатие ответов. `None` — выключено (по умолчанию).
    pub compress: Option<Compress>,
    /// Кеш ответов. `None` — выключен (по умолчанию).
    pub cache: Option<SiteCache>,
    /// Проверка клиентских сертификатов (mTLS). `None` — не запрашиваются.
    pub client_auth: Option<ClientAuth>,
}

/// `client_auth: { ca, verify }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    /// PEM с CA, которыми подписаны клиентские сертификаты.
    pub ca: PathBuf,
    /// `true` (`required`, по умолчанию): без сертификата соединение не принимается.
    /// `false` (`optional`): без сертификата можно, с неверным — нет.
    pub required: bool,
}

/// Сжатие ответов (`compress: on` или блок).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compress {
    /// В порядке предпочтения. По умолчанию `[br, gzip]`.
    pub algorithms: Vec<CompressAlgo>,
    /// Типы содержимого (`text/*`, `application/json`). Пусто — список по умолчанию.
    pub types: Vec<String>,
    /// Ответы короче не сжимаются. По умолчанию 1k.
    pub min_size: ByteSize,
    /// Уровень сжатия. `None` — по умолчанию для алгоритма (gzip 4, br 4).
    pub level: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressAlgo {
    Brotli,
    Gzip,
    Deflate,
}

/// Кеш ответов сайта (HAProxy `cache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCache {
    /// Объём на поток. Обязателен.
    pub size: ByteSize,
    /// Наибольший кешируемый ответ. По умолчанию `size / 256`, не больше `size / 2`.
    pub max_object: ByteSize,
    /// Наибольший срок хранения. По умолчанию 60s.
    pub max_age: Duration,
    /// Учитывать `Vary` (Accept-Encoding, Referer, Origin). По умолчанию `true`.
    pub vary: bool,
}

/// Строка правила в синтаксисе HAProxy и её место в файле (для сообщений об ошибках).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleText {
    pub text: String,
    pub file: String,
    pub line: usize,
    pub col: usize,
}

/// Именованная строка (`acls`): имя и текст тела в синтаксисе HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedText {
    pub name: String,
    pub body: RuleText,
}

/// Обработка обычного HTTP для сайта с HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpMode {
    /// `308` на `https://` с тем же путём (как в Caddy). Проверки ACME HTTP-01 не затрагиваются.
    #[default]
    Redirect,
    /// Обслуживать и по HTTP тоже.
    Serve,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    /// Сертификат выпускается автоматически (ACME). Режим по умолчанию.
    Auto,
    /// Только HTTP для этого сайта.
    Off,
    /// Сертификат и ключ из файлов.
    Manual { cert: PathBuf, key: PathBuf },
}

/// Маршрут: условия совпадения, действие и правила заголовков.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub matcher: Matcher,
    pub action: Action,
    /// Правила для запроса к бэкенду.
    pub headers: HeaderRules,
    /// Правила для ответа клиенту (после правил сайта).
    pub response_headers: HeaderRules,
    /// Правила `http-request` маршрута, после правил сайта.
    pub http_request: Vec<RuleText>,
    /// Правила `http-response` маршрута, до правил сайта.
    pub http_response: Vec<RuleText>,
}

/// Условия совпадения. Пустой список значит «любой».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matcher {
    pub path: PathMatch,
    /// Заглавные имена методов, например `GET`.
    pub methods: Vec<String>,
    /// Пары (имя заголовка в нижнем регистре, условие).
    pub headers: Vec<(String, ValueMatch)>,
    /// Пары (имя параметра, условие).
    pub query: Vec<(String, ValueMatch)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathMatch {
    /// Точное совпадение пути.
    Exact(String),
    /// Префикс по границе сегмента: `/v1/*` даёт `Prefix("/v1")`, `/*` даёт `Prefix("")`.
    Prefix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueMatch {
    /// Значение `*`: параметр или заголовок должен присутствовать.
    Present,
    /// Точное значение.
    Exact(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // модель конфига строится один раз; размер не важен
pub enum Action {
    /// Проксирование на бэкенды.
    Proxy(Proxy),
    /// Ответ редиректом.
    Redirect(Redirect),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// Непустой список бэкендов.
    pub backends: Vec<Backend>,
    /// По умолчанию `RoundRobin`.
    pub balance: Balance,
    pub health: HealthCheck,
    pub timeouts: Timeouts,
    pub backend_tls: BackendTls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Абсолютный адрес `http://` или `https://`.
    pub to: String,
    /// Код ответа: 301, 302, 303, 307 или 308. По умолчанию 302.
    pub code: u16,
}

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
    /// HAProxy `slowstart`: после возврата в строй вес растёт от нуля до полного за это время.
    pub slowstart: Option<Duration>,
}

/// Как проверять TLS бэкендов (`backend_tls`). По умолчанию: проверять по корням Mozilla,
/// SNI — имя хоста бэкенда.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendTls {
    /// Проверять сертификат и имя. `false` только для тестовых стендов.
    pub verify: bool,
    /// PEM с доверенными CA вместо корней Mozilla (частная PKI).
    pub ca: Option<PathBuf>,
    /// Имя для SNI и проверки сертификата вместо имени из адреса.
    pub sni: Option<String>,
}

impl Default for BackendTls {
    fn default() -> Self {
        BackendTls { verify: true, ca: None, sni: None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Balance {
    RoundRobin,
    LeastConn,
    Random,
    Source,
    Uri,
    /// `header:<имя>`, имя в нижнем регистре.
    Header(String),
    First,
}

/// Проверки здоровья бэкендов. По умолчанию включены: каждые 5s, таймаут 2s, rise 2, fall 3.
/// Поля заполнены и тогда, когда проверки выключены (`enabled: false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub enabled: bool,
    /// Путь HTTP-запроса. Для HTTP по умолчанию `/`, для TCP всегда `None`.
    pub path: Option<String>,
    pub every: Duration,
    pub timeout: Duration,
    /// Сколько успехов подряд нужно, чтобы бэкенд стал здоровым. Не меньше 1.
    pub rise: u32,
    /// Сколько неудач подряд нужно, чтобы бэкенд стал нездоровым. Не меньше 1.
    pub fall: u32,
}

/// Таймауты HTTP-маршрута. По умолчанию connect 5s, request 30s, idle 60s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub request: Duration,
    pub idle: Duration,
    /// Сколько запрос ждёт в очереди, когда все бэкенды заняты (`max_connections`). 5s.
    pub queue: Duration,
}

/// Таймауты TCP-listener-а. По умолчанию connect 5s, idle 60s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpTimeouts {
    pub connect: Duration,
    pub idle: Duration,
    /// Как `Timeouts::queue`. 5s.
    pub queue: Duration,
}

/// Правила заголовков маршрута.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderRules {
    /// Пары (имя в нижнем регистре, значение), которые выставляются.
    pub set: Vec<(String, String)>,
    /// Имена заголовков, которые удаляются.
    pub remove: Vec<String>,
}

/// Ограничение частоты: `N/период per ключ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub count: u32,
    pub period: Period,
    pub key: RateKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    Second,
    Minute,
    Hour,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateKey {
    Ip,
    /// `header:<имя>`, имя в нижнем регистре.
    Header(String),
}

/// TCP-listener: слушает порт и проксирует поток на бэкенды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpListener {
    pub listen: Address,
    pub backends: Vec<Backend>,
    /// Допустимы только `RoundRobin`, `LeastConn`, `Random`, `Source`, `First`.
    pub balance: Balance,
    pub health: HealthCheck,
    pub timeouts: TcpTimeouts,
    /// Для бэкендов с `tls`.
    pub backend_tls: BackendTls,
    /// Именованные ACL для `tcp_request`.
    pub acls: Vec<NamedText>,
    /// Правила `tcp-request` (без этого слова): `connection ...`, `session ...`, `content ...`,
    /// `inspect-delay 5s`.
    pub tcp_request: Vec<RuleText>,
    /// Читать заголовок PROXY protocol от клиента до проксирования. По умолчанию `false`.
    pub accept_proxy: bool,
    /// Отправлять заголовок PROXY protocol бэкенду. По умолчанию `Off`.
    pub send_proxy: ProxyProtocol,
    /// Максимум одновременных соединений на listener. От 1 до 10 000 000, по умолчанию 100 000.
    pub max_connections: u32,
    /// Повторы подключения к другим бэкендам при ошибке. От 0 до 10, по умолчанию 3.
    pub retries: u32,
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
