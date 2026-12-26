//! Таймауты HTTP и TCP.

use std::time::Duration;

/// Таймауты HTTP-маршрута. По умолчанию connect 5s, request 30s, idle 60s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    pub request: Duration,
    /// Сколько молчания допускается, пока передаются тела: сервера, и клиента, если для него нет
    /// отдельного `client`.
    pub idle: Duration,
    /// Сколько может молчать клиент (HAProxy `timeout client`). `None` — как `idle`.
    pub client: Option<Duration>,
    /// Сколько запрос ждёт в очереди, когда все бэкенды заняты (`max_connections`). 5s.
    pub queue: Duration,
    /// `timeout tarpit`: сколько держать соединение, которое tarpit-правило задержало. 5s.
    pub tarpit: Duration,
    /// `timeout tunnel`: сколько молчания допускается после смены протокола (WebSocket).
    /// `None` — как `idle` и `client`.
    pub tunnel: Option<Duration>,
    /// Сколько может молчать сторона, которой уже сказано, что больше ей ничего не пришлют
    /// (HAProxy `timeout client-fin`, `server-fin`; только в туннеле). `None` — как до того.
    pub client_fin: Option<Duration>,
    pub server_fin: Option<Duration>,
    /// HAProxy `option independent-streams` фронтенда и бэкенда: молчание этой стороны считается только по
    /// тому, что она сама прислала. Иначе и то, что уходит ей, продлевает ожидание.
    pub client_independent: bool,
    pub server_independent: bool,
}

impl Timeouts {
    /// `timeout tarpit` when not set: 5 s.
    pub const DEFAULT_TARPIT: Duration = Duration::from_secs(5);
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(5),
            request: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            queue: Duration::from_secs(5),
            tarpit: Timeouts::DEFAULT_TARPIT,
            tunnel: None,
            client: None,
            client_fin: None,
            server_fin: None,
            client_independent: false,
            server_independent: false,
        }
    }
}

/// Таймауты к серверам TCP-пула. По умолчанию connect 5s, idle 60s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpTimeouts {
    pub connect: Duration,
    /// Сколько молчания допускается от сервера.
    pub idle: Duration,
    /// Как `Timeouts::queue`. 5s.
    pub queue: Duration,
    /// Как в [`Timeouts`]: `None` — как `idle`.
    pub server_fin: Option<Duration>,
    pub server_independent: bool,
}

/// Таймауты клиента TCP-listener-а (HAProxy `timeout client`, `client-fin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpClientTimeouts {
    /// Сколько молчания допускается от клиента, если нет отдельного `client`.
    pub idle: Duration,
    /// Как в [`Timeouts`]: `None` — как `idle`.
    pub client: Option<Duration>,
    pub client_fin: Option<Duration>,
    pub client_independent: bool,
}
