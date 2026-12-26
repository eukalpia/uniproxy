//! Stick-таблица (`stick_tables`).

use std::time::Duration;

use super::peers::PeersRef;

/// `stick_tables: { <имя>: { type, len, size, expire, store } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickTableDef {
    pub name: String,
    /// `ip`, `ipv6`, `integer`, `string`, `binary`.
    pub key_type: String,
    /// Длина ключа для `string`/`binary` (по умолчанию 32).
    pub len: Option<u32>,
    /// Наибольшее число записей.
    pub size: u64,
    /// Сколько живёт запись без обращений.
    pub expire: Duration,
    /// Хранимые данные: `conn_cur`, `http_req_rate(10s)`, `gpc0`, `gpc(3)` ...
    pub store: Vec<String>,
    /// Секция `peers`, с которой таблица синхронизируется.
    pub peers: Option<PeersRef>,
    /// Only learns from the peers: local changes are not sent (HAProxy `recv-only`).
    pub recv_only: bool,
    /// A full table refuses new keys instead of dropping old ones (HAProxy `nopurge`).
    pub nopurge: bool,
    /// Peers get the rates of bytes in blocks of so many, 1 to 1024 (HAProxy `brates-factor`).
    pub brates_factor: u32,
    /// `srvkey: addr`: an entry names its server by address and port, and not by its name.
    pub servers_by_address: bool,
    pub file: String,
    pub line: usize,
}
