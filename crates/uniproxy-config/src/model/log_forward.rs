//! Пересылка журнала (`log_forwards`, HAProxy `log-forward`): принимает строки syslog по UDP и
//! TCP и пишет их в свои цели журнала.

use std::time::Duration;

pub use uniproxy_syslog::HostPolicy;

use super::listen::Address;
use super::route::RuleText;

/// `log_forwards: { <имя>: { bind, dgram_bind, log, global, maxconn, timeout_client, ... } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogForwardDef {
    pub name: String,
    /// TCP: сообщения с кадрами RFC 6587 (длина или строка на LF).
    pub bind: Vec<Address>,
    /// UDP, `:порт` или `ip:порт`: каждая датаграмма — одно сообщение.
    pub dgram_bind: Vec<Address>,
    /// `global: true`: к целям пересылки добавляются цели `log` верхнего уровня.
    pub global: bool,
    /// Цели `log`, в которые пишутся принятые сообщения.
    pub targets: Vec<RuleText>,
    /// Наибольшее число одновременных TCP-соединений на все адреса. Лишние ждут, пока
    /// освободится место.
    pub maxconn: u32,
    /// Сколько соединение может молчать, прежде чем его закроют.
    pub timeout_client: Duration,
    /// `option assume-rfc6587-ntf`: кадры TCP всегда строки на LF, без длины.
    pub assume_ntf: bool,
    /// `option dont-parse-log`: сообщения пересылаются как пришли, без разбора заголовка.
    pub dont_parse: bool,
    /// `option host`: имя узла в пересланном сообщении — своё или адрес отправителя.
    pub host: HostPolicy,
    pub file: String,
    pub line: usize,
}

impl LogForwardDef {
    pub const DEFAULT_MAXCONN: u32 = 10;
    pub const DEFAULT_TIMEOUT_CLIENT: Duration = Duration::from_secs(3600);
    pub const MAX_BINDS: usize = 16;
}
