//! Balancing algorithms and the config-to-algorithm mapping.

use uniproxy_config::model::Balance;

/// Алгоритм выбора сервера.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// Smooth weighted round-robin, состояние на поток.
    RoundRobin,
    /// Минимум `active / weight`, ничья — по кругу на поток.
    LeastConn,
    /// Взвешенный случайный выбор, генератор на поток.
    Random,
    /// Наименее загруженный из N случайных серверов (`random draws N`).
    RandomDraws(u32),
    /// Взвешенное rendezvous (HRW) хеширование по IP клиента.
    Source,
    /// Первый доступный сервер в порядке конфига.
    First,
    /// Взвешенное HRW по ключу запроса, который даёт вызывающий (`uri`, `header:<имя>`).
    /// Без ключа — round-robin, как в HAProxy.
    Hash,
}

/// Алгоритм из конфига, который этот модуль пока не умеет (`uri`, `header:<имя>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedBalance(pub &'static str);

/// `From` здесь не подходит: `Uri` и `Header` не имеют аналога, а orphan-правила
/// не позволяют вернуть `Option<Algo>` из `From`. Поэтому `TryFrom`.
impl TryFrom<&Balance> for Algo {
    type Error = UnsupportedBalance;

    fn try_from(balance: &Balance) -> Result<Self, Self::Error> {
        match balance {
            Balance::RoundRobin => Ok(Algo::RoundRobin),
            Balance::LeastConn => Ok(Algo::LeastConn),
            Balance::Random => Ok(Algo::Random),
            Balance::RandomDraws(n) => Ok(Algo::RandomDraws(*n)),
            Balance::Source => Ok(Algo::Source),
            Balance::First => Ok(Algo::First),
            Balance::Uri(_) | Balance::Header(_) | Balance::HeaderDomain(_) | Balance::UrlParam(_) => Ok(Algo::Hash),
            Balance::RdpCookie(_) | Balance::Hash(_) => Ok(Algo::Hash),
            // Round robin over the weights as they are: they are not changed at run time here.
            Balance::StaticRr => Ok(Algo::RoundRobin),
        }
    }
}
