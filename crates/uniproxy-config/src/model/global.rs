//! Глобальные настройки: `api`, `run`, `limits`, размеры.

use std::path::PathBuf;
use std::time::Duration;

/// `api: { token }`. Без токена API только читает (`show ...`).
#[derive(Clone, PartialEq, Eq)]
pub struct ApiConfig {
    /// Токен (`Authorization: Bearer ...`) для команд, меняющих состояние. Значение
    /// `env:ИМЯ` читается из переменной окружения при загрузке.
    pub token: Option<String>,
    /// HAProxy `tune.cli.max-payload-size`: the most bytes that the commands of one request may have.
    pub max_payload: ByteSize,
    /// HAProxy `stats timeout`: how long a connection of `listen.command_sockets` may be silent.
    pub session_timeout: Duration,
}

impl Default for ApiConfig {
    fn default() -> ApiConfig {
        ApiConfig { token: None, max_payload: ByteSize(64 << 10), session_timeout: Duration::from_secs(10) }
    }
}

impl std::fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a secret: a debug print of the configuration must not show it.
        f.debug_struct("ApiConfig").field("token", &self.token.as_ref().map(|_| "<redacted>")).finish()
    }
}

/// `server_state: { file, save }`: the state of the servers (operational state, health counter,
/// weights, addresses set at run time) is kept across reloads and restarts (HAProxy
/// `server-state-file`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStateFile {
    /// As written. A relative path is relative to the directory of the configuration.
    pub file: PathBuf,
    /// The process writes the file when it stops or is replaced by a reload (default). `false`:
    /// the file is only read, for an operator who writes it with `show servers state`.
    pub save: bool,
}

/// Where a route or a TCP pool takes the state of its servers from (`server_state`): the global file,
/// none, or a file of its own (HAProxy `load-server-state-from-file local` with its file name). A
/// relative path is relative to the directory of the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PoolState {
    #[default]
    Global,
    Off,
    File(std::path::PathBuf),
}

/// Сколько ждать соединения после сигнала остановки, если не задано (`run.hard_stop_after`).
pub const DEFAULT_HARD_STOP_AFTER: Duration = Duration::from_secs(30);

/// `run.close_spread`: когда при плавной остановке закрываются соединения клиентов.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CloseSpread {
    /// Каждое — со своим следующим ответом.
    #[default]
    AtOnce,
    /// Каждое — в свой момент этого времени (HAProxy `close-spread-time`).
    Over(Duration),
    /// Ни одно: они живут до своих таймаутов или до `hard_stop_after`.
    Never,
}

/// `run: { user, group, chroot, pidfile, hard_stop_after, close_spread, cpu_map, node,
/// description }`. Всё необязательно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAs {
    pub user: Option<String>,
    pub group: Option<String>,
    pub chroot: Option<PathBuf>,
    /// Абсолютный путь к файлу с pid мастера: пишется при старте, удаляется при выходе.
    pub pidfile: Option<PathBuf>,
    /// Сколько ждать завершения соединений после SIGTERM/SIGINT, прежде чем выйти. По умолчанию 30 с.
    pub hard_stop_after: Duration,
    pub close_spread: CloseSpread,
    /// Привязка потоков к CPU.
    pub cpu_map: CpuMap,
    /// Имя узла в `show info`, статистике и заголовках журнала (HAProxy `node`). `None` — имя
    /// машины.
    pub node: Option<String>,
    /// Описание узла в `show info` и статистике (HAProxy `description`).
    pub description: Option<String>,
    /// Открытых файлов (дескрипторов) на процесс: мягкий лимит RLIMIT_NOFILE (HAProxy `ulimit-n`).
    /// `None` — лимит, который дала система.
    pub max_open_files: Option<u64>,
    /// Жёсткий лимит RLIMIT_NOFILE (HAProxy `fd-hard-limit`). `None` — как мягкий, если задан,
    /// иначе жёсткий лимит системы.
    pub open_files_hard: Option<u64>,
    /// `true`: лимиты, которые не удалось выставить, — ошибка запуска. `false` (по умолчанию):
    /// предупреждение в журнале (HAProxy `strict-limits`).
    pub strict_limits: bool,
    /// HAProxy `mworker-max-reloads`: a worker that outlives this many reloads is killed (0 is none).
    pub mworker_max_reloads: u32,
    /// HAProxy `worker-id`: the identifier of the worker process, as `worker_id` gives it. `None`:
    /// a UUID made at start.
    pub worker_id: Option<String>,
    /// HAProxy `anonkey`: the key of `set anon on` when a session gives none. 0: no key.
    pub anon_key: u32,
    /// HAProxy `quiet`: the worker says nothing while it starts, but why it cannot.
    pub quiet: bool,
    /// HAProxy `zero-warning`: a warning ends the start, and `--check`.
    pub zero_warning: bool,
    /// HAProxy `warn-blocked-traffic-after`: a thread that has not looked at its connections for so long
    /// is told of. `None`: it is not.
    pub warn_blocked_after: Option<Duration>,
    /// HAProxy `tune.renice.runtime`: the scheduling priority from the moment it serves.
    pub nice: Option<i32>,
    /// HAProxy `tune.renice.startup`: that of the start.
    pub nice_at_start: Option<i32>,
    /// HAProxy `pp2-never-send-local`: a health check says `PROXY` in its PROXY header of version 2.
    pub proxy_v2_never_local: bool,
    /// HAProxy `on-unreliable-rules`.
    pub unreliable_rules: UnreliableRules,
    /// HAProxy `cluster-secret`: what the machines behind one address have in common, for QUIC.
    pub cluster_secret: Option<super::Secret>,
    /// HAProxy `jwt.decrypt_alg_list`, `jwt.decrypt_enc_list`: tokens with other algorithms are not
    /// decrypted. `None`: all that there are.
    pub jwt_decrypt_alg: Option<Vec<String>>,
    pub jwt_decrypt_enc: Option<Vec<String>>,
    /// HAProxy `external-check`: health checks may start programs. `None`: they may not.
    pub external_checks: Option<ExternalChecks>,
}

/// How the programs of health checks run (`run.external_checks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalChecks {
    /// They get the environment of the process as well (HAProxy `preserve-env`).
    pub preserve_env: bool,
    /// A file with the setuid mark or with capabilities gives them to a program (HAProxy
    /// `insecure-setuid-wanted`). Only on Linux it can be kept from doing so.
    pub setuid: bool,
    /// So many at a time in the whole process; the others wait.
    pub at_once: u32,
}

impl Default for ExternalChecks {
    fn default() -> ExternalChecks {
        ExternalChecks { preserve_env: false, setuid: false, at_once: 32 }
    }
}

/// What is said of a rule that refuses a request for a pattern in its path, which is easy to get around.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnreliableRules {
    /// A line at the start.
    #[default]
    Notice,
    /// A warning, which `zero_warning` makes an error.
    Warn,
    Ignore,
}

impl Default for RunAs {
    fn default() -> Self {
        RunAs {
            user: None,
            group: None,
            chroot: None,
            pidfile: None,
            hard_stop_after: DEFAULT_HARD_STOP_AFTER,
            close_spread: CloseSpread::AtOnce,
            cpu_map: CpuMap::Off,
            node: None,
            description: None,
            max_open_files: None,
            open_files_hard: None,
            strict_limits: false,
            mworker_max_reloads: 50,
            worker_id: None,
            anon_key: 0,
            quiet: false,
            zero_warning: false,
            warn_blocked_after: None,
            nice: None,
            nice_at_start: None,
            proxy_v2_never_local: false,
            unreliable_rules: UnreliableRules::Notice,
            cluster_secret: None,
            jwt_decrypt_alg: None,
            jwt_decrypt_enc: None,
            external_checks: None,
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

/// Ограничения размеров.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Максимальный размер заголовков запроса. По умолчанию 16k.
    pub max_header: ByteSize,
    /// Максимальный размер тела запроса. `None` значит без ограничения.
    pub max_body: Option<ByteSize>,
    /// Одновременных клиентских HTTP/HTTPS-соединений на процесс. По умолчанию 100 000.
    pub max_connections: u32,
    /// Из них с TLS (HAProxy `maxsslconn`). `None`: без отдельного предела.
    pub max_tls_connections: Option<u32>,
    /// Принятых за секунду (HAProxy `maxconnrate`). 0: без предела.
    pub max_connections_per_second: u32,
    /// Пропущенных правилами `tcp_request: connection` за секунду (HAProxy `maxsessrate`).
    pub max_sessions_per_second: u32,
    /// Начатых рукопожатий TLS за секунду (HAProxy `maxsslrate`).
    pub max_tls_per_second: u32,
    /// Сколько байт ответов сжимать за секунду (HAProxy `maxcomprate`); сверх — ответ уходит
    /// без сжатия. `None`: без предела.
    pub max_compression_rate: Option<ByteSize>,
    /// Насколько может быть занят поток, в процентах, чтобы начать сжимать ответ (HAProxy
    /// `maxcompcpuusage`). 100: без предела.
    pub max_compression_cpu: u8,
    /// Одновременно сжимаемых ответов на процесс (у каждого ~300 КиБ состояния). Сверх —
    /// ответ уходит без сжатия. По умолчанию 256.
    pub max_compressions: u32,
    /// Pipes of the system in use at once, through which large bodies go without being copied (Linux;
    /// HAProxy `maxpipes`). 0: every body is copied (`nosplice`). `None`: as many as the open files allow.
    pub max_pipes: Option<u32>,
    /// Как новые соединения делятся между потоками (HAProxy `tune.listener.multi-queue`).
    pub spread_connections: SpreadConnections,
    /// Обновлений таблиц, которые одна сессия `peers` отправляет подряд (HAProxy
    /// `tune.peers.max-updates-at-once`). По умолчанию 200.
    pub peers_max_updates: u32,
    /// HAProxy `h1-accept-payload-with-any-method`: GET, HEAD and DELETE of HTTP/1.0 may have a body.
    pub http10_payload: bool,
    /// HAProxy `tune.streams-elasticity`: requests at once of all HTTP/2 connections together, in
    /// percent of `max_connections`. 0: every connection has `http2.max_streams`.
    pub streams_elasticity: u32,
    /// `tune.glitches.kill.cpu-usage`: 0 to 100 percent.
    pub glitches_cpu: u8,
    /// За сколько клиент должен прислать заголовки запроса (HAProxy `timeout http-request`).
    /// По умолчанию 10 секунд.
    pub header_timeout: Duration,
    /// Сколько ждать следующего запроса на открытом соединении (HAProxy `timeout
    /// http-keep-alive`). По умолчанию 60 секунд.
    pub keepalive_timeout: Duration,
    /// За сколько клиент должен закончить рукопожатие TLS (HAProxy `timeout client-hs`).
    /// `None` — как `header_timeout`.
    pub handshake_timeout: Option<Duration>,
    /// Полей в заголовках запроса и ответа, HTTP/1.1 и HTTP/2 (HAProxy `tune.http.maxhdr`).
    /// От 1 до 32767, по умолчанию 101.
    pub max_header_fields: u32,
    /// HTTP/2 к клиентам.
    pub http2: super::Http2,
    /// HTTP/2 к серверам.
    pub http2_upstream: super::Http2Upstream,
    /// HTTP/3 к клиентам.
    pub http3: super::Http3,
    /// Буферы и порог записи TCP-сокетов (HAProxy `tune.rcvbuf.*`, `tune.sndbuf.*`, `tune.notsent-lowat.*`).
    pub sockets: super::Sockets,
    /// HAProxy `spread-checks`: интервалы проверок здоровья смещаются наугад на до этого числа
    /// процентов, 0..50. По умолчанию 0.
    pub spread_checks: u8,
    /// HAProxy `max-spread-checks`: предел между первой и последней начальной проверкой. `None`: без предела.
    pub max_spread_checks: Option<std::time::Duration>,
    /// HAProxy `tune.max-checks-per-thread`: so many health checks run at a time. 0: any number.
    pub max_checks: u32,
    /// `tune.vars.*`: how many bytes the variables may take.
    pub vars: VarLimits,
}

/// `tune.vars.*-max-size`: how many bytes the variables of each scope, and of those below it, may take.
/// 0: any number. `from_map_max` (`tune.vars.from-map.max`): the entries that one `set-vars-from-map`
/// processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarLimits {
    pub global: u64,
    pub proc: u64,
    pub sess: u64,
    pub txn: u64,
    pub reqres: u64,
    pub check: u64,
    pub from_map_max: u32,
}

impl Default for VarLimits {
    fn default() -> VarLimits {
        VarLimits { global: 0, proc: 0, sess: 0, txn: 0, reqres: 0, check: 0, from_map_max: 100 }
    }
}

/// A `set-var` or `set-var-fmt` of the global section: a `proc.` variable with its value before
/// the first request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalVar {
    /// The full name, `proc.<name>`.
    pub name: String,
    pub value: super::VarValue,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            spread_checks: 0,
            max_spread_checks: None,
            max_checks: 0,
            max_header: ByteSize(16 * 1024),
            max_body: None,
            max_connections: 100_000,
            max_tls_connections: None,
            max_connections_per_second: 0,
            max_sessions_per_second: 0,
            max_tls_per_second: 0,
            max_compression_rate: None,
            max_compression_cpu: 100,
            max_compressions: 256,
            max_pipes: None,
            spread_connections: SpreadConnections::default(),
            peers_max_updates: 200,
            http10_payload: false,
            streams_elasticity: 0,
            glitches_cpu: 0,
            header_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(60),
            handshake_timeout: None,
            max_header_fields: 101,
            http2: super::Http2::default(),
            http2_upstream: super::Http2Upstream::default(),
            http3: super::Http3::default(),
            sockets: super::Sockets::default(),
            vars: VarLimits::default(),
        }
    }
}

/// Размер в байтах (`16k` = 16·1024).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub u64);

/// A set of HTTP status codes, 100 to 599, as a bitmap: bit `code - 100` of the words. It says
/// which responses count as errors (`http_err_cnt`) or failures (`http_fail_cnt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCodes(pub [u64; 8]);

/// `http-err-codes` of the global section: 400 to 499 by default.
pub const DEFAULT_ERR_CODES: StatusCodes = StatusCodes::EMPTY.with_range(400, 499);

/// `http-fail-codes`: 500 to 599, but not 501 and 505, which clients cause (HAProxy http.c).
pub const DEFAULT_FAIL_CODES: StatusCodes = StatusCodes::EMPTY.with_range(500, 599).without(501).without(505);

impl StatusCodes {
    pub const EMPTY: StatusCodes = StatusCodes([0; 8]);

    /// The set with the codes `low` to `high` added. Both are in 100..=599.
    pub const fn with_range(self, low: u16, high: u16) -> StatusCodes {
        let mut words = self.0;
        let mut code = low;
        while code <= high {
            let i = (code - 100) as usize;
            words[i >> 6] |= 1 << (i & 63);
            code += 1;
        }
        StatusCodes(words)
    }

    /// The set without the code `code`.
    pub const fn without(self, code: u16) -> StatusCodes {
        let mut words = self.0;
        let i = (code - 100) as usize;
        words[i >> 6] &= !(1 << (i & 63));
        StatusCodes(words)
    }

    /// Whether `status` is in the set. No branch per range: a code outside 100..=599 has no word
    /// and is not in the set.
    pub fn contains(&self, status: u16) -> bool {
        let i = usize::from(status.wrapping_sub(100));
        self.0.get(i >> 6).is_some_and(|w| (w >> (i & 63)) & 1 == 1)
    }

    /// Whether `arg` is a valid argument of `http-err-codes`: the error of [`apply`](Self::apply).
    pub fn checked(self, arg: &str) -> Result<(), String> {
        let mut codes = self;
        codes.apply(arg)
    }

    /// Applies one argument of `http-err-codes` or `http-fail-codes`, as HAProxy does: a leading
    /// `+` adds its ranges, `-` removes them, and without a sign they replace the whole set. A
    /// range is `code` or `low-high`, and ranges are separated by commas.
    pub fn apply(&mut self, arg: &str) -> Result<(), String> {
        let (op, body) = match arg.as_bytes().first() {
            Some(b'+') => (1, &arg[1..]),
            Some(b'-') => (-1, &arg[1..]),
            _ => (0, arg),
        };
        let bad = || format!("неверные коды \"{arg}\": нужны диапазоны от 100 до 599, например 400-499 или +501,505");
        let mut ranges = Vec::new();
        for part in body.split(',') {
            let (low, high) = match part.split_once('-') {
                Some((low, high)) => (low, high),
                None => (part, part),
            };
            let num = |s: &str| if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { None } else { s.parse::<u16>().ok() };
            match (num(low), num(high)) {
                (Some(l), Some(h)) if (100..=599).contains(&l) && (100..=599).contains(&h) && l <= h => ranges.push((l, h)),
                _ => return Err(bad()),
            }
        }
        if op == 0 {
            // A replacement clears the set once, for the whole argument.
            *self = StatusCodes::EMPTY;
        }
        for (low, high) in ranges {
            for code in low..=high {
                let i = usize::from(code - 100);
                if op >= 0 {
                    self.0[i >> 6] |= 1 << (i & 63);
                } else {
                    self.0[i >> 6] &= !(1 << (i & 63));
                }
            }
        }
        Ok(())
    }
}

/// The codes that count as errors and as failures of responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpCodes {
    pub err: StatusCodes,
    pub fail: StatusCodes,
}

impl Default for HttpCodes {
    fn default() -> HttpCodes {
        HttpCodes { err: DEFAULT_ERR_CODES, fail: DEFAULT_FAIL_CODES }
    }
}

/// `limits.spread_connections`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpreadConnections {
    /// `load`: тому из двух потоков, у которого меньше дел.
    #[default]
    Load,
    /// `even`: по очереди (HAProxy `fair`).
    Even,
    /// `off`: как раздало ядро.
    Off,
}
