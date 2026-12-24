//! Секции `peers` (HAProxy `peers`): стик-таблицы, которые процессы и узлы обмениваются по TCP.

use std::path::PathBuf;

use super::listen::Address;

/// `peers: { <имя>: { localpeer, members } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersDef {
    pub name: String,
    /// Имя члена, который это машина (HAProxy `localpeer`). Её адрес — адрес, который слушаем.
    /// `None`: имя хоста машины.
    pub localpeer: Option<String>,
    /// Члены в порядке объявления.
    pub members: Vec<PeerDef>,
    /// TLS между членами: наш сертификат и ключ, и CA, которым подписаны сертификаты членов. Без
    /// него соединения открыты, и секция с публичным адресом даёт предупреждение.
    pub tls: Option<PeersTls>,
    pub file: String,
    pub line: usize,
}

/// TLS секции `peers`: сертификат и ключ, которыми машина представляется, и CA, которым подписаны
/// сертификаты членов. Клиент предъявляет свой сертификат, сервер его требует (взаимный TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

/// Член секции `peers` (HAProxy `peer`). Адрес — IP и порт; у локального члена это адрес, на
/// котором процесс принимает соединения других членов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDef {
    pub name: String,
    pub address: Address,
    pub file: String,
    pub line: usize,
}

/// Ссылка стик-таблицы на секцию `peers`, с местом в файле для ошибок.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersRef {
    pub name: String,
    pub line: usize,
    pub col: usize,
}
