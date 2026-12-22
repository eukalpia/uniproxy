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
    /// Секции `http_errors` (HAProxy `http-errors`), в порядке объявления.
    pub http_errors: Vec<HttpErrors>,
}

/// Статусы, которые HAProxy умеет отдавать сам (`errorfile`, `errorloc`, `errorfiles`).
pub const ERROR_CODES: [u16; 22] =
    [200, 400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 421, 422, 425, 429, 431, 500, 501, 502, 503, 504];

/// `http_errors: { <имя>: { <код>: <файл> | { loc: <url>, code: 302|303 } } }`: секция,
/// которую сайт импортирует через `errorfiles: <имя>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpErrors {
    pub name: String,
    pub entries: Vec<ErrorEntry>,
    pub file: String,
    pub line: usize,
}

/// Замена встроенной страницы ошибки HAProxy для одного статуса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEntry {
    pub code: u16,
    pub action: ErrorAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorAction {
    /// `errorfile`: файл с полным HTTP-ответом (проверяется при загрузке).
    File(PathBuf),
    /// `errorloc` (302) и `errorloc303`: редирект на `url`.
    Loc { url: String, code: u16 },
}

/// `unique_id: { format, header }`: `unique-id-format` и `unique-id-header` HAProxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqueId {
    /// Строка log-format (`%[...]`, `%ID` и т.д.), из которой строится id.
    pub format: String,
    /// Имя заголовка, в который уходит id на бэкенд. `None`: только `%ID` в журнале.
    pub header: Option<String>,
}

/// Один слот захвата: `capture request|response header <имя> len <n>` (заголовок) или
/// `declare capture request|response len <n>` (без заголовка: слот заполняет правило
/// `capture <выражение> id <номер>`). Номер слота — его позиция в списке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureSpec {
    /// Имя заголовка в нижнем регистре; `None` для объявленного слота.
    pub header: Option<String>,
    /// Наибольшая длина сохраняемого значения (байт).
    pub len: usize,
}

/// `captures: { request: [...], response: [...] }`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captures {
    pub request: Vec<CaptureSpec>,
    pub response: Vec<CaptureSpec>,
}

/// Режим соединения (`option httpclose`, `http-server-close`, `http-keep-alive`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnMode {
    /// `option http-keep-alive`: соединения живут (по умолчанию).
    #[default]
    KeepAlive,
    /// `option httpclose`: `Connection: close` клиенту и серверу.
    Close,
    /// `option http-server-close`: клиентское соединение живёт, серверное закрывается после ответа.
    ServerClose,
}

/// `http-restrict-req-hdr-names`: что делать с именами заголовков запроса вне допустимого набора.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RestrictHdrNames {
    /// Не трогать (по умолчанию).
    #[default]
    Preserve,
    /// Удалять такие заголовки.
    Delete,
    /// Отвечать 400.
    Reject,
}

/// Опции HTTP-сайта (`options: { ... }`), подмножество `option ...` HAProxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteOptions {
    pub connection: ConnMode,
    /// `option dontlog-normal`: не писать в журнал успешные (статус < 400) ответы.
    pub dontlog_normal: bool,
    /// `option originalto`: заголовок `X-Original-To` с адресом, на который пришло соединение.
    pub originalto: bool,
    /// `http-send-name-header <имя>`: заголовок с адресом выбранного сервера.
    pub send_name_header: Option<String>,
    pub restrict_req_hdr_names: RestrictHdrNames,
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
    /// Правила `http-after-response` сайта: после всех `http-response`, на каждом ответе.
    pub http_after_response: Vec<RuleText>,
    /// Сжатие ответов. `None` — выключено (по умолчанию).
    pub compress: Option<Compress>,
    /// Кеш ответов. `None` — выключен (по умолчанию).
    pub cache: Option<SiteCache>,
    /// Проверка клиентских сертификатов (mTLS). `None` — не запрашиваются.
    pub client_auth: Option<ClientAuth>,
    /// `timeouts.tarpit` правил сайта (`http_request` и т.д.). Для короткой формы `to` это
    /// tarpit единственного маршрута. С `routes` — блок `timeouts: { tarpit }` сайта.
    pub tarpit: Duration,
    /// `errorfiles <имя>`: секция `http_errors`, которую сайт импортирует.
    pub errorfiles: Option<String>,
    /// `errorfile` / `errorloc` сайта; перекрывают импортированную секцию.
    pub errors: Vec<ErrorEntry>,
    /// `unique_id`: id запроса (`unique-id-format`, `unique-id-header`).
    pub unique_id: Option<UniqueId>,
    /// `captures`: заголовки, которые сохраняются для журнала (`%hr`, `%hs`).
    pub captures: Captures,
    /// `options`: режим соединения и прочие `option` HAProxy.
    pub options: SiteOptions,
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
    /// Правила `http-after-response` маршрута: после `http-response`, на каждом ответе.
    pub http_after_response: Vec<RuleText>,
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
    /// `prefer_last_server`: клиент, который уже был на сервере, идёт на него снова, если тот может.
    pub prefer_last_server: bool,
    /// `fullconn`: число соединений бэкенда, при котором `minconn` сравнивается с `max_connections`.
    pub fullconn: Option<u32>,
    /// `pool_max_conn`: сколько простаивающих соединений держать на сервер; `None` — без лимита.
    pub pool_max_conn: Option<u32>,
    /// `pool_purge_delay`: сколько простаивающее соединение может ждать повторного использования;
    /// `None` — по умолчанию (как `keepalive`).
    pub pool_purge_delay: Option<Duration>,
    /// `force_persist`: `if|unless <условие>`; при выполнении cookie-сервер берётся даже если он недоступен.
    pub force_persist: Vec<String>,
    /// `ignore_persist`: `if|unless <условие>`; при выполнении cookie игнорируется.
    pub ignore_persist: Vec<String>,
    /// HAProxy `option persist`: запрос с cookie идёт на её сервер, даже если тот недоступен
    /// (down или maint). По умолчанию `false`.
    pub persist: bool,
}

impl Proxy {
    /// Прокси на `backends` со значениями по умолчанию.
    pub fn new(backends: Vec<Backend>) -> Self {
        Proxy {
            backends,
            balance: Balance::RoundRobin,
            health: HealthCheck::default(),
            timeouts: Timeouts::default(),
            backend_tls: BackendTls::default(),
            cookie: None,
            retries: 3,
            retry_on: RetryOn::default(),
            redispatch: None,
            use_server: Vec::new(),
            allbackups: false,
            prefer_last_server: false,
            fullconn: None,
            pool_max_conn: None,
            pool_purge_delay: None,
            force_persist: Vec::new(),
            ignore_persist: Vec::new(),
            persist: false,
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
            junk_response: false,
            response_timeout: false,
            zero_rtt_rejected: false,
            statuses: Vec::new(),
        }
    }
}

/// Режим `cookie:` (HAProxy `insert`, `rewrite`, `prefix`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieMode {
    /// UniProxy вставляет свою cookie `Set-Cookie` с id сервера.
    Insert,
    /// Значение cookie, которое ставит сам сервер, заменяется на id сервера.
    Rewrite,
    /// Перед значением cookie сервера ставится `<id>~`; префикс снимается из запросов.
    Prefix,
}

/// `cookie:` маршрута: сервер, выбранный один раз, запоминается клиентом в cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookiePersist {
    /// Имя cookie. Буквы, цифры, `_`, `-`, `.`; до 64 символов.
    pub name: String,
    /// Режим: `insert` (по умолчанию), `rewrite` или `prefix`.
    pub mode: CookieMode,
    /// `preserve` (только `insert`): если сервер сам ставит эту cookie, UniProxy её не трогает.
    pub preserve: bool,
    /// Не отдавать cookie клиенту, у которого она уже есть для обслужившего сервера, и
    /// убирать её из запроса к серверу (HAProxy `indirect`).
    pub indirect: bool,
    /// Добавлять `Cache-Control: private` к ответу с `Set-Cookie` (HAProxy `nocache`).
    pub nocache: bool,
    /// Атрибут `HttpOnly` (HAProxy `httponly`).
    pub httponly: bool,
    /// Атрибут `Secure` (HAProxy `secure`).
    pub secure: bool,
    /// Атрибут `Domain` (HAProxy `domain`).
    pub domain: Option<String>,
    /// Сколько cookie живёт без визитов (HAProxy `maxidle`).
    pub maxidle: Option<Duration>,
    /// Сколько cookie живёт с первого визита (HAProxy `maxlife`).
    pub maxlife: Option<Duration>,
    /// Ключ для id серверов, считаемых по адресу (HAProxy `dynamic` + `dynamic_cookie_key`).
    pub dynamic_cookie_key: Option<String>,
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
    /// Значение persistence-cookie, которое называет этот сервер (`cookie: <значение>`).
    /// `None` — значение выводится из адреса.
    pub cookie: Option<String>,
    /// Имя сервера для `use_server` (`name: <имя>`). Уникально в бэкендах маршрута.
    pub name: Option<String>,
    /// `minconn`: при `fullconn` лимит соединений плавно растёт от этого до `max_connections`.
    pub minconn: Option<u32>,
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
            slowstart: None,
            cookie: None,
            name: None,
            minconn: None,
        }
    }
}

/// `use_server: ["имя [if|unless <условие>]"]`: направить запрос на сервер по имени (HAProxy
/// `use-server <сервер> if|unless <условие>`). Условие — ACL из `acls:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseServer {
    /// Имя бэкенда (`name:`).
    pub server: String,
    /// `if ...` или `unless ...`; `None` — без условия.
    pub cond: Option<String>,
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
    /// HAProxy `fastinter`: интервал, пока переход состояния ещё не случился. `None` — как `every`.
    pub fastinter: Option<Duration>,
    /// HAProxy `downinter`: интервал, пока бэкенд DOWN и счётчик на нуле. `None` — как `every`.
    pub downinter: Option<Duration>,
    /// HAProxy `init-state`: состояние до первой проверки.
    pub init_state: InitState,
    /// HAProxy `option log-health-checks`: писать каждый сбой и успех проверки в лог.
    pub log_checks: bool,
    /// Вид проверки (`health.type`).
    pub kind: CheckKind,
    /// `health.expect` для HTTP: правила `http-check expect`. Пусто — статус 2xx/3xx.
    pub expect: Vec<HttpRule>,
    /// HAProxy `http-check disable-on-404`: ответ 404 переводит сервер в drain, а не в DOWN.
    pub disable_on_404: bool,
    /// `health.tcp`: шаги `tcp-check send` / `expect` (для вида `tcp` с последовательностью).
    pub tcp_steps: Vec<TcpStep>,
    /// `health.agent`: проверка агентом (HAProxy `agent-check`).
    pub agent: Option<AgentCheck>,
    /// HTTP-метод проверки (`health.method`), по умолчанию `GET`.
    pub method: String,
    /// `health.host`: значение заголовка Host; по умолчанию адрес (или TLS-имя).
    pub host: Option<String>,
    /// `health.headers`: дополнительные заголовки запроса проверки (имя, значение).
    pub headers: Vec<(String, String)>,
    /// `health.sni`: SNI и имя для проверки сертификата при TLS-проверке (HAProxy `check_sni`).
    pub sni: Option<String>,
    /// `health.observe`: пассивная проверка по трафику (HAProxy `observe`); `None` — выключена.
    pub observe: Option<ObserveMode>,
    /// `health.error_limit`: сколько ошибок подряд включают `on_error` (HAProxy `error-limit`).
    pub error_limit: u32,
    /// `health.on_error`: что делать при пороге ошибок (HAProxy `on-error`).
    pub on_error: OnError,
}

/// Значения по умолчанию для HTTP-маршрута: `GET /` каждые 5 с, 2 успеха / 3 неудачи.
impl Default for HealthCheck {
    fn default() -> Self {
        HealthCheck {
            enabled: true,
            path: Some("/".into()),
            every: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            rise: 2,
            fall: 3,
            fastinter: None,
            downinter: None,
            init_state: InitState::FullyUp,
            log_checks: false,
            kind: CheckKind::Http,
            expect: Vec::new(),
            disable_on_404: false,
            tcp_steps: Vec::new(),
            agent: None,
            method: "GET".into(),
            host: None,
            headers: Vec::new(),
            sni: None,
            observe: None,
            error_limit: 10,
            on_error: OnError::FailCheck,
        }
    }
}

impl HealthCheck {
    /// Значения по умолчанию для TCP-listener-а: проверка соединением.
    pub fn tcp() -> Self {
        HealthCheck { path: None, kind: CheckKind::Tcp, ..HealthCheck::default() }
    }
}

/// HAProxy `observe`: по каким ответам судить о здоровье по трафику.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveMode {
    /// Ошибка соединения с сервером.
    Layer4,
    /// Ответ сервера 5xx.
    Layer7,
}

/// HAProxy `on-error`: действие при пороге ошибок `error_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnError {
    /// `fastinter`: проверять чаще (интервал fastinter).
    FastInter,
    /// `fail-check` (по умолчанию): считать это неудачной проверкой.
    #[default]
    FailCheck,
    /// `sudden-death`: один следующий сбой переводит сервер в DOWN.
    SuddenDeath,
    /// `mark-down`: сразу DOWN.
    MarkDown,
}

/// HAProxy `init-state`: как сервер выглядит до первой проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitState {
    /// `up`: в строю, но первая неудача сразу переводит в DOWN.
    Up,
    /// `down`: не в строю, первый успех сразу переводит в UP.
    Down,
    /// `fully-up` (по умолчанию, как было до init-state): в строю, DOWN после `fall` неудач.
    #[default]
    FullyUp,
    /// `fully-down`: не в строю, UP после `rise` успехов.
    FullyDown,
}

/// Вид проверки здоровья.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckKind {
    /// Только TCP-соединение (или последовательность `health.tcp`, если она задана).
    #[default]
    Tcp,
    /// HTTP-запрос к `path` с правилами `expect`.
    Http,
    /// Redis: `PING`, ожидается `+PONG`.
    Redis,
    /// SMTP: баннер 3-значного кода, `HELO localhost`, ответ 2xx.
    Smtp,
}

/// Одно правило `expect` HTTP-проверки. `negate` — префикс `!`: правило должно НЕ совпасть.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRule {
    pub negate: bool,
    pub test: HttpTest,
}

/// Что проверяется в ответе HTTP-проверки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTest {
    /// `status <список>`: код из списка; диапазоны `200-299` и отдельные коды через запятую.
    Status(Vec<(u16, u16)>),
    /// `rstatus <regex>`: код, записанный десятичной строкой, совпадает с регулярным выражением.
    RStatus(String),
    /// `string <подстрока>`: подстрока в теле (первые 16 KiB).
    String(Vec<u8>),
    /// `rstring <regex>`: регулярное выражение по телу (первые 16 KiB).
    RString(String),
    /// `header <имя> [value <значение>]`: заголовок есть (и равен значению, если задано).
    Header { name: String, value: Option<String> },
}

/// Один шаг последовательности `health.tcp` (HAProxy `tcp-check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpStep {
    /// `send`: байты (строка, экранирование `\r\n` уже раскрыто) или hex через `send_binary`.
    Send(Vec<u8>),
    /// `expect`: ждать ответ, который совпадает с правилом (в пределах одного шага).
    Expect(TcpExpect),
}

/// Что ждать в ответе шага `expect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpExpect {
    /// `string`: подстрока в ответе.
    String(Vec<u8>),
    /// `rstring`: регулярное выражение по ответу (`^` — от начала ответа этого шага).
    RString(String),
    /// `binary` (hex): подстрока в ответе.
    Binary(Vec<u8>),
}

/// `health.agent`: проверка агентом. Агент отвечает строкой с весом, состоянием и лимитом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCheck {
    pub port: u16,
    /// HAProxy `agent-inter`.
    pub inter: Duration,
    /// Строка, которую отправить агенту после соединения (с переводом строки, если нужен).
    pub send: Option<Vec<u8>>,
}

/// Таймауты HTTP-маршрута. По умолчанию connect 5s, request 30s, idle 60s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub request: Duration,
    pub idle: Duration,
    /// Сколько запрос ждёт в очереди, когда все бэкенды заняты (`max_connections`). 5s.
    pub queue: Duration,
    /// `timeout tarpit`: сколько держать соединение, которое tarpit-правило задержало. 5s.
    pub tarpit: Duration,
}

impl Timeouts {
    /// `timeout tarpit` when not set: 5 s.
    pub const DEFAULT_TARPIT: Duration = Duration::from_secs(5);
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(5),
            request: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            queue: Duration::from_secs(5),
            tarpit: Timeouts::DEFAULT_TARPIT,
        }
    }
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
