//! TLS: глобальные настройки, клиентская аутентификация, версии.

use std::path::PathBuf;

/// Версия TLS: `1.2` или `1.3` (TLS 1.0 и 1.1 не поддерживаются).
pub use uniproxy_tls::TlsVersion;

/// TLS админ-эндпоинта: сертификат и ключ, и необязательная проверка клиентских сертификатов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// `client_auth` как у сайта: CA клиентов и требование сертификата.
    pub client_auth: Option<ClientAuth>,
}

/// Глобальные настройки TLS: и для сайтов, и для TLS-листенера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalTls {
    /// Почта для ACME. Пока не задана, автоматический HTTPS работает без неё.
    pub acme_email: Option<String>,
    /// Адрес каталога ACME. `None` — Let's Encrypt (боевой).
    pub acme_ca: Option<String>,
    /// Каталог для аккаунта и сертификатов ACME. `None` — значение по умолчанию бинарника.
    pub storage: Option<std::path::PathBuf>,
    /// Наименьшая версия TLS (`min_version`). По умолчанию `1.2`.
    pub min_version: TlsVersion,
    /// Наибольшая версия TLS (`max_version`). По умолчанию `1.3`.
    pub max_version: TlsVersion,
    /// Наборы шифров (`cipher_suites`): TLS 1.2 `ciphers` и TLS 1.3 `ciphersuites` вместе.
    /// Пусто — все, что есть в rustls и ring.
    pub cipher_suites: Vec<String>,
    /// Кривые для ECDHE (`curves`). Пусто — все.
    pub curves: Vec<String>,
    /// Билеты сессии (`tickets`). По умолчанию `true`, как раньше.
    pub tickets: bool,
    /// Файлы сертификатов и каталоги с ними (`certs`), по порядку конфигурации.
    pub certs: Vec<std::path::PathBuf>,
}

impl Default for GlobalTls {
    fn default() -> Self {
        GlobalTls {
            acme_email: None,
            acme_ca: None,
            storage: None,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
            tickets: true,
            certs: Vec::new(),
        }
    }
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
