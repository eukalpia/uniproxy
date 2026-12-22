//! Бэкенд и его TLS.

use std::path::PathBuf;
use std::time::Duration;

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
        }
    }
}

/// Как проверять TLS бэкендов (`backend_tls`). По умолчанию: проверять по корням Mozilla,
/// SNI — имя хоста бэкенда.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendTls {
    /// Проверять сертификат и имя. `false` только для тестовых стендов.
    pub verify: bool,
    /// PEM с доверенными CA вместо корней Mozilla (частная PKI).
    pub ca: Option<PathBuf>,
    /// Имя для SNI и проверки сертификата вместо имени из адреса.
    pub sni: Option<String>,
}

impl Default for BackendTls {
    fn default() -> Self {
        BackendTls { verify: true, ca: None, sni: None }
    }
}
