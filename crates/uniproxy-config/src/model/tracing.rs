//! `tracing`: распределённая трассировка (OpenTelemetry), спаны по OTLP/HTTP.

use std::path::PathBuf;
use std::time::Duration;

use super::secret::Secret;

/// Блок `tracing` верхнего уровня.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracing {
    pub endpoint: TraceEndpoint,
    /// `service.name` ресурса.
    pub service: String,
    /// Доля записываемых трасс в миллионных долях.
    pub sample: u32,
    /// Заголовки каждого запроса к коллектору. Значения в журнал не попадают.
    pub headers: Vec<(String, Secret)>,
    /// Прочие атрибуты ресурса, в порядке файла.
    pub attributes: Vec<(String, String)>,
    pub trust_parent: TrustParent,
    /// PEM с корнями для `https` вместо общеизвестных.
    pub ca: Option<PathBuf>,
    /// Сколько спанов может ждать отправки.
    pub queue: u32,
    /// Сколько ждать коллектор при одной отправке.
    pub timeout: Duration,
}

/// `http://host[:port]/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEndpoint {
    pub https: bool,
    /// Имя или адрес, IPv6 без скобок.
    pub host: String,
    pub port: u16,
    /// Как в запросе, начинается с `/`.
    pub path: String,
}

/// Кому верить в `traceparent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrustParent {
    /// От `trusted_proxies` — всё; от остальных только id трассы, решение о записи своё.
    #[default]
    Trusted,
    /// Всё от всех.
    Always,
    /// Ничего ни от кого: каждый запрос начинает новую трассу.
    Never,
}

/// `tracing` сайта или маршрута.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceUse {
    /// `off`: запросы не трассируются, заголовки клиента идут как есть.
    Off,
    /// `{ sample }`: своя доля, в миллионных.
    Sample(u32),
}
