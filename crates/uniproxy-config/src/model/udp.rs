//! UDP-листенер: датаграммы клиентов и их серверы.

use std::time::Duration;

use super::tcp::TcpListener;

/// `udp: [{ listen, to, ... }]`. Датаграммы одного клиента (адрес и порт) — это сеанс: он остаётся на
/// своём сервере, пока не кончится.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpListener {
    /// То, что есть и у TCP-листенера: где он слушает, его серверы, правила `connection`, журнал и номера.
    /// Остального (TLS, маршрутов, таймаутов) здесь нет, поля стоят по умолчанию.
    pub base: TcpListener,
    /// Имя в статистике: `udp:<имя>` вместо `udp:<адрес>`.
    pub name: Option<String>,
    /// Сколько сеанс может молчать с обеих сторон.
    pub timeout: Duration,
    /// Сколько ответов ждать на каждую датаграмму клиента: после них сеанс кончается. `None`: сколько
    /// придёт, до `timeout`. 0: ни одного, и сервер для каждой датаграммы выбирается заново.
    pub responses: Option<u32>,
    /// Наибольшее число сеансов. `None`: сколько позволяет предел открытых файлов, см.
    /// [`UdpListener::DEFAULT_SESSIONS`].
    pub max_sessions: Option<u32>,
    /// То же для одного клиента (адрес IPv4 или сеть IPv6 /64). `None`: четверть от `max_sessions`, но
    /// не меньше [`UdpListener::LEAST_PER_CLIENT`].
    pub max_sessions_per_client: Option<u32>,
}

impl UdpListener {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
    /// Сеансов без `max_sessions`, если открытых файлов хватает.
    pub const DEFAULT_SESSIONS: u32 = 65_536;
    /// За одним адресом может быть целая компания.
    pub const LEAST_PER_CLIENT: u32 = 1024;

    /// Предел для одного клиента при `sessions` сеансах всего.
    pub fn per_client(&self, sessions: u32) -> u32 {
        self.max_sessions_per_client.unwrap_or_else(|| (sessions / 4).max(Self::LEAST_PER_CLIENT)).min(sessions)
    }
}
