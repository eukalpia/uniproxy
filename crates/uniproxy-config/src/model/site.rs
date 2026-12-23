//! Сайт: хост, TLS, сжатие, кэш.

use std::time::Duration;

use super::errors::ErrorEntry;
use super::global::ByteSize;
use super::log::SiteLog;
use super::options::{Captures, SiteOptions, UniqueId};
use super::route::{HeaderRules, HttpMode, NamedText, RateLimit, Route, RuleText};
use super::tls::{ClientAuth, TlsMode};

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
    /// The log settings of the site, when its section has any (see `SiteLog`).
    pub log: Option<SiteLog>,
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
