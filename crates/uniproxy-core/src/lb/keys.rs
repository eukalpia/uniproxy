//! Hashes of client addresses and server addresses, stable across config reloads.

use std::net::{IpAddr, SocketAddr};

const CLIENT_TAG_V4: u64 = 0x0000_0004_0000_0004;
const CLIENT_TAG_V6: u64 = 0x0000_0006_0000_0006;

/// Хеш клиента: IPv4 или IPv6 адрес в одно 64-битное значение.
pub(super) fn client_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(a) => mix64(u64::from(u32::from(a)) ^ CLIENT_TAG_V4),
        IpAddr::V6(a) => {
            let v = u128::from(a);
            mix64((v >> 64) as u64 ^ mix64(v as u64 ^ CLIENT_TAG_V6))
        }
    }
}

/// The hash of a server's name; of an address, if that is what the name is.
pub(super) fn name_key(name: &str) -> u64 {
    match name.parse() {
        Ok(addr) => addr_key(addr),
        Err(_) => name.bytes().fold(0x9e37_79b9_7f4a_7c15, |h, b| mix64(h ^ u64::from(b))),
    }
}

/// Финализатор SplitMix64: дешёвое перемешивание битов без зависимостей.
fn addr_key(addr: SocketAddr) -> u64 {
    let ip = client_key(addr.ip());
    mix64(ip ^ mix64(u64::from(addr.port()) ^ 0x9e37_79b9_7f4a_7c15))
}

pub(super) fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
