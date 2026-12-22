//! Диапазоны IP-адресов.

use std::net::IpAddr;

/// `10.0.0.0/8`, `2001:db8::/32` или один адрес.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// `None`, если префикс длиннее адреса или в адресе есть биты за префиксом (почти всегда
    /// опечатка: `10.1.0.0/8`).
    pub fn new(addr: IpAddr, prefix: u8) -> Option<IpNet> {
        let (bits, width) = to_bits(addr);
        if prefix > width || bits & !mask(prefix, width) != 0 {
            return None;
        }
        Some(IpNet { addr, prefix })
    }

    /// Адрес и длина префикса.
    pub fn parts(&self) -> (IpAddr, u8) {
        (self.addr, self.prefix)
    }

    /// Входит ли адрес в диапазон. IPv4 внутри IPv6 (`::ffff:10.0.0.1`) считается IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ((net, width), (ip, ip_width)) = (to_bits(self.addr), to_bits(ip.to_canonical()));
        width == ip_width && ip & mask(self.prefix, width) == net
    }
}

/// Адрес как число и его длина в битах.
fn to_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(a.to_bits()), 32),
        IpAddr::V6(a) => (a.to_bits(), 128),
    }
}

/// Старшие `prefix` бит из `width`.
fn mask(prefix: u8, width: u8) -> u128 {
    let all = u128::MAX >> (128 - u32::from(width));
    all & !all.checked_shr(u32::from(prefix)).unwrap_or(0)
}
