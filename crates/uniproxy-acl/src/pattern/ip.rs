//! IP network patterns (`-m ip`, 7.1.6): IPv4 and IPv6 prefixes, and their containment test.

use std::net::IpAddr;

/// An IPv4 or IPv6 network. IPv4 addresses are kept in the low 32 bits of a 128-bit value
/// with `prefix` counted over the whole 128 bits (`96 + mask`), so one comparison serves both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPat {
    bits: u128,
    prefix: u8,
    v4: bool,
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) }
}

/// The IPv4 address embedded in an IPv6 address, for the 2002:IPV4::, ::IPV4 and ::ffff:IPV4
/// forms of 7.1.6. `::` and `::1` are unspecified and IPv6 loopback (RFC 4291), not IPv4 addresses.
fn embedded_v4(a: u128) -> Option<u32> {
    if (a >> 112) == 0x2002 {
        Some(((a >> 80) & 0xffff_ffff) as u32)
    } else if ((a >> 32) == 0 && a > 1) || (a >> 32) == 0xffff {
        Some(a as u32)
    } else {
        None
    }
}

impl IpPat {
    /// Parses `address[/mask]`. IPv4 may be abbreviated (`10.12/8` is `10.12.0.0/8`). Host names
    /// are never resolved; a name is an error.
    pub fn parse(text: &str) -> Result<IpPat, String> {
        let (addr, mask) = match text.split_once('/') {
            Some((a, m)) => (a, Some(m)),
            None => (text, None),
        };
        if addr.contains(':') {
            let ip: std::net::Ipv6Addr = addr
                .parse()
                .map_err(|_| format!("'{text}' is not an IPv6 address"))?;
            let prefix = parse_prefix(mask, 128)?;
            return Ok(IpPat {
                bits: u128::from(ip) & mask128(prefix),
                prefix,
                v4: false,
            });
        }
        let parts: Vec<&str> = addr.split('.').collect();
        let looks_numeric = parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
        if !looks_numeric || parts.len() > 4 {
            return Err(format!("'{text}' is not an IP address (host names are not resolved)"));
        }
        let mut octets = [0u8; 4];
        for (slot, part) in octets.iter_mut().zip(&parts) {
            *slot = part
                .parse()
                .map_err(|_| format!("'{text}' has an octet out of range"))?;
        }
        let prefix = parse_prefix(mask, 32)?;
        let raw = u32::from_be_bytes(octets);
        let net = raw & (u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0));
        Ok(IpPat {
            bits: u128::from(net),
            prefix: 96 + prefix,
            v4: true,
        })
    }

    /// Prefix length over the 128-bit representation: larger means more specific.
    pub fn specificity(&self) -> u8 {
        self.prefix
    }

    pub(crate) fn is_v4(&self) -> bool {
        self.v4
    }

    /// The address of the network, over 128 bits.
    pub(crate) fn bits(&self) -> u128 {
        self.bits
    }

    pub(crate) fn mask(prefix: u8) -> u128 {
        mask128(prefix)
    }

    /// Whether `ip` is a 6to4 IPv6 address (`2002::/16`), where an embedded IPv4 `/p` fixes
    /// `16 + p` bits of the 128-bit address rather than `96 + p`.
    pub(crate) fn is_6to4(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V6(a) if (u128::from(a) >> 112) == 0x2002)
    }

    /// What `ip` is compared with IPv4 and with IPv6 networks as (the mixing rules of 7.1.6).
    pub(crate) fn forms(ip: IpAddr) -> (Option<u128>, Option<u128>) {
        match ip {
            IpAddr::V4(a) => {
                let a = u128::from(u32::from(a));
                (Some(a), Some((0xffff << 32) | a))
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                (embedded_v4(a).map(u128::from), Some(a))
            }
        }
    }

    /// Whether `ip` falls inside this network, applying the IPv4/IPv6 mixing rules of 7.1.6.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (v4, v6) = IpPat::forms(ip);
        let form = if self.v4 { v4 } else { v6 };
        form.is_some_and(|bits| (bits ^ self.bits) & mask128(self.prefix) == 0)
    }
}

fn parse_prefix(mask: Option<&str>, max: u8) -> Result<u8, String> {
    match mask {
        None => Ok(max),
        Some(m) => {
            let p: u8 = m
                .parse()
                .map_err(|_| format!("'/{m}' is not a valid prefix length"))?;
            if p > max {
                return Err(format!("prefix length {p} exceeds {max}"));
            }
            Ok(p)
        }
    }
}
