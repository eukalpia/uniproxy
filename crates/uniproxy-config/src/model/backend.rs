//! Бэкенд и его TLS.

use std::path::PathBuf;
use std::time::Duration;

use uniproxy_tls::TlsVersion;

use super::listen::Address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    pub addr: Address,
    /// Вес от 1 до 256, по умолчанию 1.
    pub weight: u16,
    /// Резервный бэкенд: берётся только если основные недоступны. По умолчанию `false`.
    pub backup: bool,
    /// Сколько соединений одновременно отдаётся этому бэкенду (HAProxy `maxconn`).
    /// Сверх — запрос ждёт в очереди маршрута до `timeouts.queue`. `None` — без лимита.
    pub max_connections: Option<u32>,
    /// Говорить с бэкендом по TLS (`https://host` или `tls: true`). По умолчанию `false`.
    pub tls: bool,
    /// Speak HTTP/2 to the server: `h2c://host:port` in the clear, `h2://host` over TLS (there
    /// a server that only knows HTTP/1.1 gets that), or `http2: true`.
    pub http2: bool,
    /// HAProxy `slowstart`: после возврата в строй вес растёт от нуля до полного за это время.
    pub slowstart: Option<Duration>,
    /// Значение persistence-cookie, которое называет этот сервер (`cookie: <значение>`).
    /// `None` — значение выводится из адреса.
    pub cookie: Option<String>,
    /// Имя сервера для `use_server` (`name: <имя>`). Уникально в бэкендах маршрута.
    pub name: Option<String>,
    /// `minconn`: при `fullconn` лимит соединений плавно растёт от этого до `max_connections`.
    pub minconn: Option<u32>,
    /// How many servers the name stands for.
    pub replicas: Replicas,
}

/// How many servers stand behind the name of a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replicas {
    /// One. If the name has several addresses, the others are for when the first does not answer.
    One,
    /// One for each address of the name, as many as this at most (`replicas`).
    Addresses(u16),
    /// One for each SRV record of the name, as many as this at most: the address begins with an
    /// underscore and has no port (`_http._tcp.app.consul`).
    Records(u16),
}

impl Replicas {
    /// Places for servers.
    pub fn count(self) -> usize {
        match self {
            Replicas::One => 1,
            Replicas::Addresses(n) | Replicas::Records(n) => usize::from(n),
        }
    }
}

impl Backend {
    /// Бэкенд с адресом и значениями по умолчанию.
    pub fn new(addr: Address) -> Self {
        Backend {
            addr,
            weight: 1,
            backup: false,
            max_connections: None,
            tls: false,
            http2: false,
            slowstart: None,
            cookie: None,
            name: None,
            minconn: None,
            replicas: Replicas::One,
        }
    }
}

/// Как проверять TLS бэкендов и каким TLS разговаривать (`backend_tls`). По умолчанию: проверять
/// по корням Mozilla, SNI — имя хоста бэкенда, TLS 1.2–1.3 со всеми наборами rustls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackendTls {
    /// Проверять сертификат и имя. `false` только для тестовых стендов.
    pub verify: bool,
    /// PEM с доверенными CA вместо корней Mozilla (частная PKI).
    pub ca: Option<PathBuf>,
    /// Имя для SNI и проверки сертификата вместо имени из адреса.
    pub sni: Option<String>,
    /// Имя, которое должен носить сертификат сервера, вместо SNI (`verify_host`).
    pub verify_host: Option<String>,
    /// PEM со списками отзыва (`crl`) для сертификата сервера.
    pub crl: Option<PathBuf>,
    /// Клиентский сертификат, который мы показываем серверу (`cert`, PEM).
    pub cert: Option<PathBuf>,
    /// Ключ к `cert` (`key`, PEM).
    pub key: Option<PathBuf>,
    /// Наименьшая версия TLS (`min_version`). По умолчанию `1.2`.
    pub min_version: TlsVersion,
    /// Наибольшая версия TLS (`max_version`). По умолчанию `1.3`.
    pub max_version: TlsVersion,
    /// Наборы шифров (`cipher_suites`). Пусто — все.
    pub cipher_suites: Vec<String>,
    /// Кривые (`curves`). Пусто — все.
    pub curves: Vec<String>,
}

impl Default for BackendTls {
    fn default() -> Self {
        BackendTls {
            verify: true,
            ca: None,
            sni: None,
            verify_host: None,
            crl: None,
            cert: None,
            key: None,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            curves: Vec::new(),
        }
    }
}
