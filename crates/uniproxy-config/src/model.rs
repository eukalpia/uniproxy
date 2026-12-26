//! Канонический типизированный конфиг.
//!
//! Всё, что здесь лежит, уже нормализовано: сокращения раскрыты, значения по
//! умолчанию подставлены явно. Поля не `Option` там, где у значения есть
//! умолчание; `Option` означает «отсутствие» (например, нет ограничения частоты).

mod acme_dns;
mod backend;
mod ident;
mod bandwidth;
mod command_socket;
mod cookie;
mod dns;
mod errors;
mod fastcgi;
mod files;
mod forward_auth;
mod global;
mod health;
mod http2;
mod http3;
mod sockets;
mod listen;
mod log;
mod mail;
mod mirror;
mod peers;
mod log_forward;
mod net;
mod options;
mod proxy;
mod proxy_v2;
mod replace;
mod ring;
mod route;
mod secret;
mod server_socket;
mod signed;
mod site;
mod spoe;
mod ssi;
mod stats_page;
mod stick;
mod tcp;
mod timeouts;
mod tls;
mod tracing;
mod udp;
mod userlists;
mod vrrp;

pub use self::acme_dns::*;
pub use self::backend::*;
pub use self::ident::*;
pub use self::bandwidth::*;
pub use self::command_socket::*;
pub use self::cookie::*;
pub use self::dns::*;
pub use self::errors::*;
pub use self::fastcgi::*;
pub use self::files::*;
pub use self::forward_auth::*;
pub use self::global::*;
pub use self::health::*;
pub use self::http2::*;
pub use self::http3::*;
pub use self::sockets::*;
pub use self::listen::*;
pub use self::log::*;
pub use self::mail::*;
pub use self::mirror::*;
pub use self::peers::*;
pub use self::log_forward::*;
pub use self::net::*;
pub use self::options::*;
pub use self::proxy::*;
pub use self::proxy_v2::*;
pub use self::replace::*;
pub use self::ring::*;
pub use self::route::*;
pub use self::secret::*;
pub use self::server_socket::*;
pub use self::signed::*;
pub use self::site::*;
pub use self::spoe::*;
pub use self::ssi::*;
pub use self::stats_page::*;
pub use self::stick::*;
pub use self::tcp::*;
pub use self::timeouts::*;
pub use self::tls::*;
pub use self::tracing::*;
pub use self::udp::*;
pub use self::userlists::*;
pub use self::vrrp::*;

/// Полный конфиг после разбора и проверки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: Listen,
    pub tls: GlobalTls,
    pub log: LogConfig,
    pub limits: Limits,
    /// Прокси перед нами (CDN, балансировщик), чьим `X-Forwarded-*` можно верить. Для запросов
    /// от них клиент — тот, кого они назвали, а не они сами.
    pub trusted_proxies: Trusted,
    /// Who is asked for the addresses of servers that are given by name.
    pub dns: Dns,
    /// `resolvers`: named DNS servers for `do-resolve`, by name.
    pub resolvers: Vec<(String, Resolver)>,
    /// `log_profiles`: the lines of `do-log profile <name>`, by name.
    pub log_profiles: Vec<(String, LogProfile)>,
    /// `loggers`: named lists of syslog targets, for `log to <name>` and `do-log to <name>`.
    pub loggers: Vec<(String, Vec<RuleText>)>,
    /// The sections of the top-level `acme` block, in the order of the file.
    pub acme: Vec<NamedAcme>,
    /// Сайты в порядке объявления в файле.
    pub sites: Vec<Site>,
    /// TCP-listener-ы в порядке объявления в файле.
    pub tcp: Vec<TcpListener>,
    /// UDP-листенеры (`udp`) в порядке объявления в файле.
    pub udp: Vec<UdpListener>,
    /// Списки пользователей для `http_auth(<список>)` и `http-request auth` (HAProxy 3.4).
    pub userlists: Vec<UserlistDef>,
    /// От чьего имени работать после открытия портов (HAProxy `user`, `group`, `chroot`).
    pub run: RunAs,
    /// Runtime API на админ-эндпоинте.
    pub api: ApiConfig,
    /// `server_state`: where the state of the servers is kept (HAProxy `server-state-file`).
    pub server_state: Option<ServerStateFile>,
    /// `stats_file`: the counters are read from it at start, and written to it at a graceful stop
    /// (HAProxy `stats-file`). A relative path is relative to the directory of the configuration.
    pub stats_file: Option<std::path::PathBuf>,
    /// Stick-таблицы (HAProxy `stick-table`), общие для всех сайтов.
    pub stick_tables: Vec<StickTableDef>,
    /// Ограничения скорости (HAProxy `filter bwlim-in` и `bwlim-out`), общие для всех сайтов и
    /// TCP-листенеров.
    pub bandwidth: Vec<BandwidthDef>,
    /// Секции `http_errors` (HAProxy `http-errors`), в порядке объявления.
    pub http_errors: Vec<HttpErrors>,
    /// Приложения FastCGI (`fastcgi_apps`, HAProxy `fcgi-app`), в порядке объявления.
    pub fastcgi_apps: Vec<FastcgiAppDef>,
    /// Кольцевые буферы журнала (`rings`, HAProxy `ring`), в порядке объявления.
    pub rings: Vec<RingDef>,
    /// Пересылка журнала (`log_forwards`, HAProxy `log-forward`), в порядке объявления.
    pub log_forwards: Vec<LogForwardDef>,
    /// Секции `mailers` (HAProxy `mailers`): куда уходят письма о смене состояния серверов.
    pub mailers: Vec<MailersDef>,
    /// Секции `peers` (HAProxy `peers`), в порядке объявления.
    pub peers: Vec<PeersDef>,
    /// `vrrp`: addresses that this machine shares with others, in the order of the file.
    pub vrrp: Vec<VrrpDef>,
    /// `set_vars`: the `proc.` variables that have a value before the first request (HAProxy
    /// global `set-var`, `set-var-fmt`), in order.
    pub global_vars: Vec<GlobalVar>,
    /// `http_err_codes` and `http_fail_codes`: which responses count as errors and failures.
    pub http_codes: HttpCodes,
    /// `tracing`: distributed tracing to an OpenTelemetry collector.
    pub tracing: Option<Tracing>,
    /// Top-level `spoe` engines (external agents spoken to over SPOP), in declaration order.
    pub spoe: Vec<SpoeEngine>,
}

impl Config {
    /// TCP-листенеры, а за ними то, что с ними общего у UDP-листенеров.
    pub fn streams(&self) -> impl Iterator<Item = &TcpListener> + Clone {
        self.tcp.iter().chain(self.udp.iter().map(|u| &u.base))
    }
}
