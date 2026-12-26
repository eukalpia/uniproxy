//! Сайт: хост, TLS, сжатие, кэш.

use std::borrow::Cow;
use std::path::PathBuf;
use std::time::Duration;

use super::acme_dns::DnsProvider;
use super::errors::ErrorEntry;
use super::global::ByteSize;
use super::log::SiteLog;
use super::options::{Captures, SiteOptions, UniqueId};
use super::route::{HeaderRules, HttpMode, MaxBody, NamedText, RateLimit, Route, RuleText};
use super::tls::{ClientAuth, TlsMode};

/// Сайт: хост (возможно, с `*.`) и его маршруты.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Имя хоста в нижнем регистре, например `example.com` или `*.example.com`.
    pub host: String,
    /// На каком из `listen.more` он стоит (`"example.com@имя"`). `None`: на главных адресах.
    pub listener: Option<String>,
    /// По умолчанию `Auto`.
    pub tls: TlsMode,
    /// `tls: {dns_provider: ...}`: its certificate is proved by dns-01 with this provider, whatever its section says.
    pub dns_provider: Option<DnsProvider>,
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
    /// Bodies that come compressed and are opened here. `None`: they pass as they are.
    pub decompress: Option<Decompress>,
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
    /// SPOE engines attached to this site (`spoe: [engine]`, HAProxy `filter spoe`).
    pub spoe: Vec<RuleText>,
    /// `forward_auth` of the routes that say nothing of their own.
    pub forward_auth: super::forward_auth::AuthUse,
    /// `tracing` маршрутов без своего: `None` — как у всех.
    pub tracing: Option<super::tracing::TraceUse>,
    /// `max_body` маршрутов без своего: `None` — `limits.max_body`.
    pub max_body: Option<MaxBody>,
    /// `replace` маршрутов без своего.
    pub replace: Option<super::replace::ReplaceUse>,
    /// `signed` маршрутов без своего.
    pub signed: Option<super::signed::SignedUse>,
    /// `ssi` маршрутов без своего.
    pub ssi: Option<super::ssi::SsiUse>,
}

impl Site {
    /// Как в ключе блока `sites`: `example.com` или `example.com@internal`. Двух сайтов с одним ключом
    /// нет, а с одним именем хоста — могут быть.
    pub fn key(&self) -> Cow<'_, str> {
        match &self.listener {
            None => Cow::Borrowed(&self.host),
            Some(listener) => Cow::Owned(format!("{}@{listener}", self.host)),
        }
    }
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
    /// The servers do not hear that the client takes compressed answers, so that only the proxy compresses
    /// (HAProxy `compression offload`).
    pub offload: bool,
    /// Compresses the bodies of requests for the servers, which have to take this coding.
    pub requests: Option<CompressAlgo>,
}

/// `decompress` (HAProxy `decompression`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decompress {
    /// The bodies of requests, for the servers.
    pub request: Opening,
    /// Those of responses, for the rules, the cache and the clients.
    pub response: Opening,
    /// `gzip` and `deflate`, or one of them.
    pub algorithms: Vec<CompressAlgo>,
    /// So many times as large as it came may a body become, once it is larger than a megabyte.
    /// `None`: without a limit. By default 100.
    pub max_ratio: Option<u32>,
}

/// Which bodies of one direction are opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Opening {
    #[default]
    Off,
    /// Those that can be; the others pass as they are.
    Auto,
    /// All: a body with another coding does not pass.
    Always,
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
    /// Второй уровень, на диске. `None` — только память.
    pub disk: Option<CacheDisk>,
    /// Когда отдаётся ответ, который уже не свежий. `None` — никогда.
    pub stale: Option<CacheStale>,
    /// Сколько ответ хранится после свежести, чтобы спросить сервер, годится ли он ещё. По умолчанию 0.
    pub keep: Duration,
    /// Один запрос к серверу за всех, кто ждёт того же ответа; сколько ждать. `None` — каждый спрашивает сам.
    pub coalesce: Option<Duration>,
    /// Большие файлы, от которых просят часть, берутся и хранятся кусками такого размера.
    pub slice: Option<ByteSize>,
    /// Сроки ответов, которые сами их не называют, по кодам. Ноль (`own`) — только если ответ его называет. Коды,
    /// которых здесь нет, не хранятся (кроме 200).
    pub valid: Vec<(u16, Duration)>,
}

/// `cache.stale`: устаревшие ответы (RFC 5861).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStale {
    /// Сколько после свежести ответ отдаётся вместо ошибки сервера. По умолчанию 0.
    pub if_error: Duration,
    /// Сколько он отдаётся сразу, пока обновляется. По умолчанию 0.
    pub while_revalidate: Duration,
    /// Не дольше, что бы ни просил сервер в `Cache-Control`. По умолчанию 168h (или больше, если больше сами сроки).
    pub max: Duration,
    /// Сколько ждать сервер, когда есть чем его заменить. По умолчанию 2s.
    pub after: Duration,
    /// Какие коды сервера считаются ошибкой. По умолчанию 500, 502, 503, 504.
    pub statuses: Vec<u16>,
}

/// `cache.disk`: ответы в файлах, одни на все потоки. Переживают перезапуск.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheDisk {
    /// Каталог только для этого кеша. Относительный — от каталога конфигурации.
    pub path: PathBuf,
    /// Сколько места могут занять все файлы. Обязателен.
    pub size: ByteSize,
    /// Наибольший ответ. По умолчанию `size / 10`, но не больше 1g; не больше `size / 2`.
    pub max_object: ByteSize,
    /// Пока на диске свободно меньше, новое не сохраняется. По умолчанию 1g.
    pub min_free: ByteSize,
}
