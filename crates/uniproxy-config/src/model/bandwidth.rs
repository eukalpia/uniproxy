//! Ограничения скорости (`bandwidth`).

use std::time::Duration;

/// Чью скорость ограничивает лимит.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandwidthWay {
    /// От клиента к серверу (HAProxy `bwlim-in`).
    Upload,
    /// От сервера к клиенту (HAProxy `bwlim-out`).
    Download,
}

/// `bandwidth: { <имя>: { download: 10m/s, per: src, min_size: 1460b } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthDef {
    pub name: String,
    pub way: BandwidthWay,
    /// Столько байт за `period`.
    pub bytes: u64,
    pub period: Duration,
    /// Выражение с ключом: все потоки с одним ключом делят лимит. `None`: лимит у каждого
    /// запроса или TCP-соединения свой. Проверяется при сборке сервиса.
    pub per: Option<String>,
    /// Меньше за раз не передаётся, если есть что передать.
    pub min_size: u32,
    pub file: String,
    pub line: usize,
}

impl BandwidthDef {
    pub const DEFAULT_MIN_SIZE: u32 = 1460;
}
