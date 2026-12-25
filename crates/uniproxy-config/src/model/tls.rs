//! TLS: глобальные настройки, клиентская аутентификация, версии.

use std::path::PathBuf;

/// Версия TLS: `1.2` или `1.3` (TLS 1.0 и 1.1 не поддерживаются).
pub use uniproxy_tls::TlsVersion;
/// The crt-list parser, which the importer uses to read the files that a `crt-list` names.
pub use uniproxy_tls::parse_crt_list;
/// Чей порядок решает, какой из общих наборов шифров берётся (`cipher_order`).
pub use uniproxy_tls::CipherOrder;
pub use uniproxy_tls::{
    ListRead, curve_canonical_name, curve_names, read_ciphers, read_ciphersuites, read_curves, read_sigalgs, suite_iana_name, suite_version,
    suites_of_version,
};

/// TLS админ-эндпоинта: сертификат и ключ, и необязательная проверка клиентских сертификатов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// `client_auth` как у сайта: CA клиентов и требование сертификата.
    pub client_auth: Option<ClientAuth>,
}

/// Глобальные настройки TLS: и для сайтов, и для TLS-листенера.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalTls {
    /// Почта для ACME. Пока не задана, автоматический HTTPS работает без неё.
    pub acme_email: Option<String>,
    /// Адрес каталога ACME. `None` — Let's Encrypt (боевой).
    pub acme_ca: Option<String>,
    /// Каталог для аккаунта и сертификатов ACME. `None` — значение по умолчанию бинарника.
    pub storage: Option<PathBuf>,
    /// Для сайтов, и для TCP-слушателей, у которых не сказано иное.
    pub policy: TlsPolicy,
    /// Файлы сертификатов и каталоги с ними (`certs`), по порядку конфигурации.
    pub certs: Vec<CertRef>,
    /// Клиент, чьё имя не покрыто сертификатом, и клиент без SNI, получают сертификат из этого
    /// файла или каталога (`default_cert`; каталог — его первый файл), или пары `{cert, key}`.
    /// Файл тоже обслуживается под своими именами. `None` — не получают.
    pub default_cert: Option<CertRef>,
    /// Файлы списков сертификатов (`crt_lists`, crt-list HAProxy): строка на сертификат, с
    /// параметрами в скобках и фильтрами SNI. Читаются процессом и перечитываются при перезагрузке.
    pub crt_lists: Vec<PathBuf>,
    /// `strict_sni`: a name that no certificate has, and a client without a name, get no
    /// certificate (the handshake fails), instead of the default one (HAProxy `strict-sni`).
    pub strict_sni: bool,
    /// `ocsp`: the automatic update of the OCSP responses that are stapled (HAProxy `ocsp-update`).
    pub ocsp: OcspUpdate,
}

/// `tls.ocsp`: how the stapled OCSP responses are kept up to date. Off by default: no request
/// goes to a responder unless `update` is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspUpdate {
    /// `update: on|off`. Off: responses are stapled only when they are given as files.
    pub update: bool,
    /// `min_delay`: the shortest time between two requests for one certificate (HAProxy
    /// `tune.ssl.ocsp-update.mindelay`). 5 minutes.
    pub min_delay: std::time::Duration,
    /// `max_delay`: the longest time between two requests (`tune.ssl.ocsp-update.maxdelay`). 1 hour.
    pub max_delay: std::time::Duration,
    /// `timeout`: one deadline for a whole request to a responder (`ocsp-update.timeout`). 10 seconds.
    pub timeout: std::time::Duration,
    /// `proxy`: an `http://` proxy that the requests go through (`ocsp-update.httpproxy`).
    pub proxy: Option<String>,
}

impl Default for OcspUpdate {
    fn default() -> Self {
        OcspUpdate {
            update: false,
            min_delay: std::time::Duration::from_secs(300),
            max_delay: std::time::Duration::from_secs(3600),
            timeout: std::time::Duration::from_secs(10),
            proxy: None,
        }
    }
}

/// An entry of `certs`: a file or a directory with the key inside or beside it (`<file>.key`), or
/// a certificate file whose key is another file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRef {
    Path(PathBuf),
    Pair { cert: PathBuf, key: PathBuf },
}

impl From<PathBuf> for CertRef {
    fn from(p: PathBuf) -> CertRef {
        CertRef::Path(p)
    }
}

/// Какой TLS принимает слушатель.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPolicy {
    /// Наименьшая версия TLS (`min_version`). По умолчанию `1.2`.
    pub min_version: TlsVersion,
    /// Наибольшая версия TLS (`max_version`). По умолчанию `1.3`.
    pub max_version: TlsVersion,
    /// Наборы шифров (`cipher_suites`): TLS 1.2 `ciphers` и TLS 1.3 `ciphersuites` вместе.
    /// Пусто — все, что есть в rustls и ring.
    pub cipher_suites: Vec<String>,
    /// `client`, по умолчанию: берётся первый набор клиента, `server`: первый из `cipher_suites`.
    pub cipher_order: CipherOrder,
    /// Кривые для ECDHE (`curves`). Пусто — все.
    pub curves: Vec<String>,
    /// Билеты сессии (`tickets`). По умолчанию `true`.
    pub tickets: bool,
    /// Алгоритмы подписи сервера (`sigalgs`) именами OpenSSL. Пусто — все.
    pub sigalgs: Vec<String>,
    /// Алгоритмы подписи клиентских сертификатов (`client_sigalgs`). Пусто — все.
    pub client_sigalgs: Vec<String>,
    /// Файл ключей билетов сессии (`ticket_keys`, `tls-ticket-keys` в HAProxy). `None`: ключи
    /// этого процесса, случайные.
    pub ticket_keys: Option<std::path::PathBuf>,
    /// Сколько живёт сессия: в кеше и в билете (`session_lifetime`, `tune.ssl.lifetime`). 5 минут.
    pub session_lifetime: std::time::Duration,
    /// Сколько сессий помнит кеш идентификаторов (`session_cache`, `tune.ssl.cachesize`). 0 — нет кеша.
    pub session_cache: u32,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        TlsPolicy {
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            cipher_order: CipherOrder::Client,
            curves: Vec::new(),
            tickets: true,
            sigalgs: Vec::new(),
            client_sigalgs: Vec::new(),
            ticket_keys: None,
            session_lifetime: std::time::Duration::from_secs(300),
            session_cache: 20_000,
        }
    }
}

/// `tcp[].tls`: слушатель заканчивает TLS сам, к серверам идёт расшифрованный поток.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpTls {
    /// Сертификат для клиента, чьё имя не покрыто `certs`, и клиента без SNI: файл или каталог (его
    /// первый файл). Без него такой клиент получает отказ.
    pub cert: Option<PathBuf>,
    /// Ключ `cert`. `None`: он в том же файле или в `<файл>.key`.
    pub key: Option<PathBuf>,
    /// Файлы сертификатов и каталоги с ними; клиент получает сертификат по имени.
    pub certs: Vec<CertRef>,
    pub policy: TlsPolicy,
    /// Протоколы ALPN в порядке предпочтения. Пусто — ALPN клиента не важен.
    pub alpn: Vec<String>,
    pub client_auth: Option<ClientAuth>,
    /// Файлы crt-list (`crt_lists`), как у `tls`.
    pub crt_lists: Vec<PathBuf>,
    /// `strict_sni`, как у `tls`: без имени в строках и без SNI рукопожатие отказывает.
    pub strict_sni: bool,
}

/// `client_auth: { ca, verify, crl }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    /// PEM с CA, которыми подписаны клиентские сертификаты.
    pub ca: PathBuf,
    /// `true` (`required`, по умолчанию): без сертификата соединение не принимается.
    /// `false` (`optional`): без сертификата можно, с неверным — нет.
    pub required: bool,
    /// PEM со списками отзыва этих CA.
    pub crl: Option<PathBuf>,
    /// `true` (по умолчанию): CertificateRequest называет CA файла, как HAProxy. `false`
    /// (`ca_names: false`, bind `no-ca-names`): названий нет, клиент шлёт любой свой сертификат.
    pub ca_names: bool,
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
