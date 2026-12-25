//! Секции `peers` (HAProxy `peers`): стик-таблицы, которые процессы и узлы обмениваются по TCP.

use std::net::IpAddr;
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
    /// Networks that may connect besides the addresses of the members (NAT). Without `tls` a
    /// connection is taken only from a member's address or from these; with `tls` the certificate
    /// decides.
    pub allow: Vec<Net>,
    /// Number of shards (`shards`): an entry goes only to the members of its shard. 0: none.
    pub shards: u32,
    /// TLS между членами: наш сертификат и ключ, и CA, которым подписаны сертификаты членов. Без
    /// него соединения открыты, и секция с публичным адресом даёт предупреждение.
    pub tls: Option<PeersTls>,
    pub file: String,
    pub line: usize,
}

/// A network, `addr/prefix`. A plain address is a network of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Net {
    /// Whether `ip` is in the network. An IPv4 address is never in an IPv6 network, and the other
    /// way round.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// Whether a connection from `ip` may be taken: it is in one of the networks.
pub fn allowed(nets: &[Net], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(ip))
}

/// Whether a plain connection from `from` is taken at all: from an address of a member (`members`:
/// the addresses of the other members and of this machine's listener), from this machine itself
/// (exactly 127.0.0.1 or ::1, where the old process of a reload teaches), or from `nets`. Other
/// loopback addresses are strangers too.
pub fn may_connect(nets: &[Net], members: &[IpAddr], from: IpAddr) -> bool {
    let this_machine = from == IpAddr::from([127, 0, 0, 1]) || from == IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
    this_machine || members.contains(&from) || allowed(nets, from)
}

/// TLS секции `peers`: сертификат и ключ, которыми машина представляется, и CA, которым подписаны
/// сертификаты членов. Клиент предъявляет свой сертификат, сервер его требует (взаимный TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersTls {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    /// Сертификат, которому доверяет `ca`, годится для члена любого имени (как HAProxy, которая
    /// имени не проверяет). По умолчанию `false`: сертификат должен называть член по имени.
    pub any_name: bool,
}

/// Член секции `peers` (HAProxy `peer`). Адрес — IP и порт; у локального члена это адрес, на
/// котором процесс принимает соединения других членов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerDef {
    pub name: String,
    pub address: Address,
    /// The shard of this member (1 to the section's `shards`); 0: no shard, it gets every entry.
    pub shard: u32,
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
