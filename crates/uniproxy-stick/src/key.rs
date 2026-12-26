//! Key normalisation: the bytes a key is stored and compared as, per [`KeyType`].
//!
//! Rules from `reference/haproxy/src/stick_table.c` (`stksess_setkey`):
//! - string: cut at the first NUL, cut to `len - 1` bytes, zero-padded to `len`;
//! - binary: zero-padded to `len` when shorter, cut when longer;
//! - ip: 4 bytes, also of an IPv4 address that is written as IPv6; ipv6: 16 bytes, with an IPv4
//!   address mapped to `::ffff:a.b.c.d`;
//! - integer: 4 bytes, big-endian.
//!
//! Two keys that normalise to the same bytes address the same entry.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::error::KeyError;
use crate::schema::KeyType;

/// A key as the caller has it, before normalisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    /// IP address (IPv4 or IPv6).
    Ip(IpAddr),
    /// Signed 32-bit integer.
    Int(i32),
    /// String bytes.
    Str(&'a [u8]),
    /// Binary bytes.
    Bin(&'a [u8]),
}

/// The stored bytes for `key` in a table of key type `kind` and length `key_len`.
pub(crate) fn normalize(
    kind: KeyType,
    key_len: usize,
    key: &Key<'_>,
) -> Result<Arc<[u8]>, KeyError> {
    let wrong = || KeyError::WrongType { expected: kind };
    let bytes: Vec<u8> = match (kind, key) {
        (KeyType::Ip, Key::Ip(ip)) => ipv4_of(*ip).ok_or_else(wrong)?.octets().to_vec(),
        (KeyType::Ipv6, Key::Ip(IpAddr::V4(v4))) => v4.to_ipv6_mapped().octets().to_vec(),
        (KeyType::Ipv6, Key::Ip(IpAddr::V6(v6))) => v6.octets().to_vec(),
        (KeyType::Integer, Key::Int(v)) => v.to_be_bytes().to_vec(),
        (KeyType::String, Key::Str(s)) => {
            let cut = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            let max = key_len.saturating_sub(1);
            let mut out = s[..cut.min(max)].to_vec();
            out.resize(key_len, 0);
            out
        }
        (KeyType::Binary, Key::Bin(b)) => {
            let mut out = b[..b.len().min(key_len)].to_vec();
            out.resize(key_len, 0);
            out
        }
        _ => return Err(wrong()),
    };
    Ok(Arc::from(bytes))
}

/// The IPv4 address that `ip` is, or that is in it: `::ffff:a.b.c.d`, `::a.b.c.d` and
/// `2002:a.b.c.d::` (`v6tov4` in tools.c). `::` and `::1` are addresses of IPv6 alone.
fn ipv4_of(ip: IpAddr) -> Option<Ipv4Addr> {
    let v6 = match ip {
        IpAddr::V4(v4) => return Some(v4),
        IpAddr::V6(v6) => u128::from(v6),
    };
    let bits = match v6 >> 32 {
        0 if v6 > 1 => v6,
        0xffff => v6,
        _ if v6 >> 112 == 0x2002 => v6 >> 80,
        _ => return None,
    };
    Some(Ipv4Addr::from(bits as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_key_lengths() {
        let v4 = normalize(KeyType::Ip, 0, &Key::Ip(IpAddr::V4([1, 2, 3, 4].into()))).unwrap();
        assert_eq!(&*v4, &[1, 2, 3, 4]);
    }
}
