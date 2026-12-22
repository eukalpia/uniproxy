//! TLS: глобальные настройки, клиентская аутентификация, версии.

use std::path::PathBuf;

/// Наименьшая версия TLS, которую принимает сервер (`tls.min_version`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MinTlsVersion {
    #[default]
    Tls12,
    Tls13,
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

/// `client_auth: { ca, verify }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    /// PEM с CA, которыми подписаны клиентские сертификаты.
    pub ca: PathBuf,
    /// `true` (`required`, по умолчанию): без сертификата соединение не принимается.
    /// `false` (`optional`): без сертификата можно, с неверным — нет.
    pub required: bool,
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
