//! Проверка здоровья бэкенда.

use std::time::Duration;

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
    /// `health.host`: значение заголовка Host, log-format; по умолчанию адрес (или TLS-имя). Пустая
    /// строка: запрос без заголовка Host, как шлёт HAProxy по умолчанию.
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
    /// `health.port`: проверки идут на этот порт, а не на порт сервера (HAProxy `port`).
    pub port: Option<u16>,
    /// `health.addr`: проверки идут на этот адрес, а не на адрес сервера (HAProxy `addr`).
    pub addr: Option<std::net::IpAddr>,
    /// `health.tls`: проверка по TLS (`true`, HAProxy `check-ssl`) или открытым текстом (`false`,
    /// `no-check-ssl`). Без ключа: как трафик, если проверка идёт на адрес сервера.
    pub tls: Option<bool>,
    /// `health.path_fmt`: путь запроса как формат (HAProxy `uri-lf`); вместо `path`.
    pub path_fmt: Option<String>,
    /// `health.body` / `health.body_fmt`: тело запроса проверки, как текст или как формат (`body-lf`).
    pub body: Option<HttpBody>,
    /// `health.vars`: `set-var` и `unset-var` до запроса, по порядку (HAProxy `http-check set-var`).
    pub vars: Vec<VarAction>,
    /// `health.h2`: HTTP-проверка по HTTP/2 (`check-proto h2`): h2c без TLS, `h2` по ALPN с TLS.
    pub h2: bool,
    /// The FastCGI application of the route, when it uses one: an HTTP check then runs the
    /// application (FastCGI request, CGI reply), as HAProxy checks FastCGI servers. Set from the
    /// route's `fastcgi`, not written by hand.
    pub fcgi: Option<FcgiCheck>,
    /// `health.send_state`: заголовок `X-Haproxy-Server-State` с состоянием сервера (HAProxy `http-check send-state`).
    pub send_state: bool,
    /// `health.send_proxy`: заголовок PROXY в проверке (`true`, HAProxy `check-send-proxy`) или без
    /// него (`false`). Без ключа: как трафик, если проверка идёт на адрес сервера.
    pub send_proxy: Option<bool>,
    /// `health.socks4`: `false` — мимо прокси SOCKS4, через который идёт трафик (HAProxy: сервер с
    /// `socks4` без `check-via-socks4`). Без ключа: как трафик.
    pub socks4: Option<bool>,
    /// `health.then`: the following connections of the check, in order (HAProxy: the rules after
    /// the first `connect`). Empty for a check of one connection. The first connection is the
    /// keys above; each item here is a connection of its own, see [`CheckLink`].
    pub then: Vec<CheckLink>,
    /// `health.version`: the HTTP version of the request line, `HTTP/1.0` or `HTTP/1.1` (HAProxy `ver`,
    /// `option httpchk ... <version>`). Unset: HTTP/1.1, as UniProxy has always sent it.
    pub version: Option<String>,
    /// `health.comment`: the text of the first connection in the log of a failed check (HAProxy:
    /// `comment` before `connect`, or `connect ... comment`). Empty: the reason has none.
    pub comment: Option<String>,
    /// `health.port_expr`: an expression for the port (HAProxy `connect port <expr>`). Without a
    /// port in its value it is as if there were none.
    pub port_expr: Option<String>,
    /// `health.alpn`: the protocols that the TLS of the check offers, with commas between them (HAProxy
    /// `check-alpn`, `connect alpn`). An HTTP check speaks HTTP/2 if the server chooses `h2`.
    pub alpn: Option<String>,
    /// `health.send_comment`: the text for a request that could not be sent (`http-check send comment`).
    pub send_comment: Option<String>,
    /// `health.reuse`: an HTTP check leaves its connection open for the next one (HAProxy
    /// `check-reuse-pool`, whose checks take one of the connections of the traffic).
    pub reuse: bool,
}

/// One of the following connections of a check (`health.then`). The check's first connection is
/// described by the keys of `health` itself, so a list of one connection is the simple form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckLink {
    /// Where and how this connection is made (`connect:` in YAML; an empty map is `connect`).
    pub connect: LinkConnect,
    /// What the connection does: the probe keys of the check (`kind` is the check's; `path`,
    /// `method`, `headers`, `body`, `vars`, `expect`, `tcp`, `h2`, `send_state`, `disable_on_404`).
    /// Only those fields are read; its `then` is empty.
    pub probe: HealthCheck,
}

/// The parameters of one `connect` of a check (HAProxy `connect` options, tcpcheck.c). Each `None`
/// or `false` means the check's own value, as the first connection has it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkConnect {
    /// `default`: the check's own parameters, as written at the top of `health`; the other fields
    /// then stay unset.
    pub default: bool,
    /// `port`: where this connection goes.
    pub port: Option<u16>,
    /// `port_expr`: the same as an expression (HAProxy `port <expr>`).
    pub port_expr: Option<String>,
    /// `addr`: the address of this connection.
    pub addr: Option<std::net::IpAddr>,
    /// `ssl`: TLS for this connection (`true`), plain text (`false`); unset: as the check.
    pub tls: Option<bool>,
    /// `sni`: the TLS name of this connection.
    pub sni: Option<String>,
    /// `alpn`: the protocols offered on this connection's TLS, with commas between them.
    pub alpn: Option<String>,
    /// `send_proxy`: a PROXY header on this connection; unset: as the check.
    pub send_proxy: Option<bool>,
    /// `socks4`: `false`: past the SOCKS4 proxy of the traffic; unset: as the check.
    pub socks4: Option<bool>,
    /// `comment`: the text of this connection in the log of a failed check.
    pub comment: Option<String>,
}

/// `to[].check`: что в проверках одного сервера иначе, чем в `health` маршрута (у HAProxy это
/// параметры `server`). `None` — как у маршрута.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerCheck {
    /// `check: off`: сервер не проверяется и считается живым (у HAProxy — `server` без `check`).
    pub off: bool,
    /// `check: имя`: проверка из раздела `checks`, которой проверяется этот сервер вместо проверки
    /// маршрута (у HAProxy — `healthcheck NAME` в строке `server`). Поля ниже её уточняют.
    pub base: Option<Box<HealthCheck>>,
    /// Имя проверки из `checks`, которой взят `base`. Нужно для записи конфига; при загрузке
    /// задаётся самим `check: NAME` или `use: NAME`.
    pub base_name: Option<String>,
    pub port: Option<u16>,
    pub addr: Option<std::net::IpAddr>,
    pub tls: Option<bool>,
    pub send_proxy: Option<bool>,
    pub socks4: Option<bool>,
    pub sni: Option<String>,
    pub every: Option<Duration>,
    pub timeout: Option<Duration>,
    pub fastinter: Option<Duration>,
    pub downinter: Option<Duration>,
    pub rise: Option<u32>,
    pub fall: Option<u32>,
    /// `observe` of this server: `Some(None)` is `observe` off here, `None` is the route's.
    pub observe: Option<Option<ObserveMode>>,
    /// `check-proto h2` of this server: `Some(true)` HTTP/2, `Some(false)` HTTP/1.1.
    pub h2: Option<bool>,
    /// `check-alpn` and `check-reuse-pool` of this server.
    pub alpn: Option<String>,
    pub reuse: Option<bool>,
    pub error_limit: Option<u32>,
    pub on_error: Option<OnError>,
    pub init_state: Option<InitState>,
    /// `agent`: `Some(None)` is `no-agent-check` here, `None` is the route's.
    pub agent: Option<Option<AgentCheck>>,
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
            port: None,
            addr: None,
            tls: None,
            send_proxy: None,
            socks4: None,
            path_fmt: None,
            body: None,
            vars: Vec::new(),
            send_state: false,
            h2: false,
            fcgi: None,
            then: Vec::new(),
            comment: None,
            version: None,
            port_expr: None,
            alpn: None,
            send_comment: None,
            reuse: false,
        }
    }
}

/// The application that an HTTP check of a FastCGI route runs: its document root and index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcgiCheck {
    pub docroot: String,
    /// Appended to a script name that ends with `/`. Empty when none.
    pub index: String,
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
    /// MySQL (`option mysql-check`). С `user` — ответ на подключение и ответ сервера на вход;
    /// без `user` — только приветствие сервера.
    Mysql { user: Option<String>, mode: MysqlMode },
    /// PostgreSQL (`option pgsql-check user`): стартовое сообщение с пользователем, ответ `R` или `E`.
    Pgsql { user: String },
    /// LDAP (`option ldap-check`): анонимный bind, ожидается resultCode 0.
    Ldap,
    /// SSL hello (`option ssl-hello-chk`): ClientHello SSLv3, ожидается запись TLS.
    SslHello,
    /// gRPC health (`grpc.health.v1.Health/Check`) over HTTP/2 for `service` (empty: the server as a
    /// whole). Passes when the reply says SERVING. Not an HAProxy kind.
    Grpc { service: String },
    /// SPOP health (`option spop-check`): HAPROXY-HELLO with `healthcheck: true`, expects AGENT-HELLO.
    Spop,
    /// A datagram, and an answer that begins with `begins` and has `contains` in it (empty: any answer).
    /// Not an HAProxy kind.
    Udp { send: Vec<u8>, begins: Vec<u8>, contains: Vec<u8> },
    /// A DNS query for the addresses of `name` over UDP: any answer to it is good. Not an HAProxy kind.
    Dns { name: String },
    /// A program of the operator (`option external-check`), a path or a name that is looked for in the
    /// directories of `path`, which is also its `PATH`. Needs `run.external_checks`.
    External { command: String, path: String },
}

/// Where a program is looked for whose place is not given, and its `PATH`. (HAProxy leaves `PATH` empty.)
pub const EXTERNAL_PATH: &str = "/usr/bin:/bin";

/// `health.mysql`: форма пакета входа MySQL (HAProxy `post-41` / `pre-41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MysqlMode {
    /// Протокол 4.1 и новее: `post41`, по умолчанию.
    #[default]
    Post41,
    /// Протокол 4.0: `pre41`.
    Pre41,
}

/// Почему `user` не помещается в пакет проверки (пределы tcpcheck.c), или `None`.
/// Используется и декодером конфига, и импортом, и самой проверкой.
pub fn user_problem(kind: &CheckKind, user: &str) -> Option<&'static str> {
    let (overhead, max) = match kind {
        // tcpcheck.c: packetlen = userlen + 7 + 27 (post-41), userlen + 7 (pre-41); 3-byte length.
        CheckKind::Mysql { mode: MysqlMode::Post41, .. } => (34, 0xFF_FFFF),
        CheckKind::Mysql { mode: MysqlMode::Pre41, .. } => (7, 0xFF_FFFF),
        // tcpcheck.c: packetlen = 15 + userlen; 4-byte length.
        CheckKind::Pgsql { .. } => (15, u32::MAX as usize),
        _ => return None,
    };
    if user.is_empty() {
        return Some("user пустой");
    }
    // The username is NUL-terminated on the wire; a NUL would cut it short.
    if user.contains('\0') {
        return Some("user содержит NUL");
    }
    if user.len() + overhead > max {
        return Some("user не помещается в пакет проверки");
    }
    None
}

/// Одно правило `expect` HTTP-проверки. `negate` — префикс `!`: правило должно НЕ совпасть.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRule {
    pub negate: bool,
    pub test: HttpTest,
    /// `comment <msg>`: добавляется к причине, если правило не выполнилось (HAProxy `comment`).
    pub comment: Option<String>,
    /// `min-recv`, `ok-status`, `error-status`, `tout-status` правила.
    pub opts: ExpectOpts,
}

/// When an `expect` rule is judged, and what follows from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpectOpts {
    /// `min_recv`: the reply is judged when so many bytes have come, or its end, and that is
    /// final. `None`: at once, and again with all that comes while there is no match.
    pub min_recv: Option<u32>,
    /// `on_match: drain`: when all rules hold and this is the last one, the server keeps the
    /// clients it has and gets no new ones (HAProxy `ok-status L7OKC`).
    pub drain_on_match: bool,
    /// `on_mismatch: drain`: the same when the rule does not hold, in place of a failed check
    /// (`error-status L7OKC`).
    pub drain_on_mismatch: bool,
}

/// What a name or a value of a header must be like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub how: PatternHow,
    pub text: String,
}

impl Pattern {
    /// The text itself.
    pub fn is(text: impl Into<String>) -> Pattern {
        Pattern { how: PatternHow::Is, text: text.into() }
    }
}

/// How the text of a [`Pattern`] is compared (HAProxy `-m str|beg|end|sub|reg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternHow {
    Is,
    Begins,
    Ends,
    Contains,
    Regex,
}

impl PatternHow {
    /// Each way, with what its key ends in: `name`, `name_beg`, `name_end`, `name_sub`, `name_reg`.
    pub const ALL: [(PatternHow, &'static str); 5] = [
        (PatternHow::Is, ""),
        (PatternHow::Begins, "_beg"),
        (PatternHow::Ends, "_end"),
        (PatternHow::Contains, "_sub"),
        (PatternHow::Regex, "_reg"),
    ];

    /// What the key of this way ends in.
    pub fn suffix(self) -> &'static str {
        PatternHow::ALL.iter().find(|(how, _)| *how == self).map_or("", |(_, suffix)| suffix)
    }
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
    /// `header`: a header with such a name and, when `value` is given, such a value. Each value of
    /// a list with commas is looked at by itself; with `whole`, the line is taken as it is
    /// (HAProxy `hdr` and `fhdr`).
    Header { name: Pattern, value: Option<Pattern>, whole: bool },
}

/// Один шаг последовательности `health.tcp` (HAProxy `tcp-check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpStep {
    /// `send`: байты (строка, экранирование `\r\n` уже раскрыто) или hex через `send_binary`.
    Send(Vec<u8>),
    /// `send_fmt`: формат (HAProxy `send-lf`): его значение уходит как есть.
    SendFmt(String),
    /// `send_binary_fmt`: формат из hex-цифр (HAProxy `send-binary-lf`).
    SendBinaryFmt(String),
    /// `expect`: ждать ответ, который совпадает с правилом (в пределах одного шага). `comment`
    /// добавляется к причине, если правило не выполнилось.
    Expect(TcpExpect, Option<String>, ExpectOpts),
    /// `set_var` и `unset_var`: переменная проверки.
    Var(VarAction),
    /// `comment` у `send`: стоит перед ним и говорит, что было не так, если его не отправить.
    Comment(String),
}

/// `body` of an HTTP check: text as it is, or a log-format string (`body-lf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpBody {
    Text(String),
    Fmt(String),
}

/// A variable action of a check (HAProxy `set-var`, `set-var-fmt`, `unset-var`). `name` has its
/// scope: `check.x` lives for one run of the check, `proc.x` for the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarAction {
    Set { name: String, conds: Vec<VarCond>, value: VarValue },
    Unset { name: String },
}

/// What a `set-var` stores: a sample expression (`expr`) or a log-format string (`fmt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarValue {
    Expr(String),
    Fmt(String),
}

/// The conditions of `set-var` (`ifexists`, `ifempty`, `ifset`, `ifgt`, ...): all must hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarCond {
    IfExists,
    IfNotExists,
    IfSet,
    IfNotSet,
    IfEmpty,
    IfNotEmpty,
    IfGt,
    IfLt,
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
    /// `rbinary`: регулярное выражение по ответу в hex (каждый байт — две цифры).
    RBinary(String),
    /// `string-lf`: формат (log-format), его текст ищется в ответе, когда шаг выполняется.
    StringLf(String),
    /// `binary-lf`: формат, текст которого — hex-цифры; ищется как байты.
    BinaryLf(String),
    /// `"!string"`: that is not in the reply.
    Not(Box<TcpExpect>),
}

/// `health.agent`: проверка агентом. Агент отвечает строкой с весом, состоянием и лимитом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCheck {
    /// HAProxy `agent-addr`: where the agent listens. `None`: the server's address.
    pub addr: Option<std::net::IpAddr>,
    pub port: u16,
    /// HAProxy `agent-inter`.
    pub inter: Duration,
    /// Строка, которую отправить агенту после соединения (с переводом строки, если нужен).
    pub send: Option<Vec<u8>>,
}
