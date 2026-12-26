//! The message of the protocol, the advertisement (RFC 9568, 5.2). The same bytes for IPv4 and IPv6:
//!
//! ```text
//! version 3, type 1 | id | priority | number of addresses
//! 4 bits of nothing, 12 bits: hundredths of a second between two of them | checksum
//! the addresses
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The number of the protocol in the IP header.
pub const PROTOCOL: u8 = 112;
/// The only TTL and hop limit of a packet that no router has passed on.
pub const TTL: u8 = 255;
/// Who listens to the masters.
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);

const VERSION: u8 = 3;
const ADVERTISEMENT: u8 = 1;
/// The bytes before the addresses.
const HEAD: usize = 8;
/// The most addresses in one message.
pub const MOST_ADDRESSES: usize = 255;
/// The longest message, and the longest datagram with it: the header of IPv4 takes up to 60 bytes.
pub const LONGEST: usize = 60 + HEAD + MOST_ADDRESSES * 16;

/// The group that belongs to a family.
pub fn group(v6: bool) -> IpAddr {
    if v6 { GROUP_V6.into() } else { GROUP_V4.into() }
}

/// The time between two advertisements, in hundredths of a second: 1 to 4095.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Every(u16);

impl Every {
    const MOST: u16 = 0xfff;

    fn of(hundredths: u16) -> Option<Every> {
        (1..=Every::MOST).contains(&hundredths).then_some(Every(hundredths))
    }

    /// `None`: the protocol has no way to say this time.
    pub fn new(time: Duration) -> Option<Every> {
        let nanos = time.as_nanos();
        let hundredths = u16::try_from(nanos / 10_000_000).ok()?;
        Every::of(hundredths).filter(|_| nanos.is_multiple_of(10_000_000))
    }

    pub fn time(self) -> Duration {
        Duration::from_millis(u64::from(self.0) * 10)
    }
}

/// What the IP header says of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub from: IpAddr,
    pub to: IpAddr,
    /// The hop limit of IPv6.
    pub ttl: u8,
}

/// A message that keeps to the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advert<'a> {
    pub id: u8,
    /// 0: the master leaves. 255: the addresses are its own.
    pub priority: u8,
    pub every: Every,
    /// Whether the checksum covers the addresses of the IP header too, see [`Sum`].
    pub sum: Sum,
    addresses: &'a [u8],
    v6: bool,
}

impl Advert<'_> {
    /// Whether it names these addresses and no others, in whatever order.
    pub fn names(&self, addresses: impl Iterator<Item = IpAddr> + Clone) -> bool {
        let each = if self.v6 { 16 } else { 4 };
        let has = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => !self.v6 && self.addresses.chunks_exact(each).any(|a| a == ip.octets()),
            IpAddr::V6(ip) => self.v6 && self.addresses.chunks_exact(each).any(|a| a == ip.octets()),
        };
        self.addresses.len() / each == addresses.clone().count() && addresses.clone().all(has)
    }
}

/// What the checksum of a message over IPv4 covers. The older text of version 3 (RFC 5798) has been read
/// in both ways: keepalived takes a part of the IP header into it, as is done over IPv6, and others only
/// the message. Both are understood; what is sent is what the other side was last heard to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sum {
    #[default]
    WithHeader,
    MessageOnly,
}

/// Why a packet is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// It may come from another network.
    Ttl(u8),
    /// Nobody can have sent it from there.
    Sender,
    Version(u8),
    Kind(u8),
    Id,
    NoAddresses,
    /// It is shorter or longer than its number of addresses says.
    Length,
    Every,
    Checksum,
}

impl fmt::Display for Bad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bad::Ttl(ttl) => write!(f, "its TTL is {ttl} and not 255: a router has passed it on"),
            Bad::Sender => f.write_str("no machine has the address that it comes from"),
            Bad::Version(v) => write!(f, "it is of version {v} of VRRP, and only version 3 is spoken here (keepalived: vrrp_version 3)"),
            Bad::Kind(kind) => write!(f, "its type is {kind}, which is unknown"),
            Bad::Id => f.write_str("it has the id 0"),
            Bad::NoAddresses => f.write_str("it names no address"),
            Bad::Length => f.write_str("its length is wrong"),
            Bad::Every => f.write_str("it has no interval"),
            Bad::Checksum => f.write_str("its checksum is wrong"),
        }
    }
}

/// Takes the header off a datagram of IPv4, as a raw socket gives it. `None`: it is none, or carries
/// something else.
pub fn open_ipv4(datagram: &[u8]) -> Option<(Envelope, &[u8])> {
    let head: &[u8; 20] = datagram.first_chunk()?;
    let len = usize::from(head[0] & 0xf) * 4;
    let total = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if head[0] >> 4 != 4 || len < head.len() || head[9] != PROTOCOL {
        return None;
    }
    let [.., a, b, c, d, e, f, g, h] = *head;
    let envelope = Envelope { from: Ipv4Addr::new(a, b, c, d).into(), to: Ipv4Addr::new(e, f, g, h).into(), ttl: head[8] };
    Some((envelope, datagram.get(len..total)?))
}

/// The id that a message is for, before anything of it is checked. (It stands at the same place in the
/// older versions.)
pub fn id_of(message: &[u8]) -> Option<u8> {
    message.get(1).copied()
}

/// Reads a message, and checks everything of it that can be checked without knowing the configuration.
pub fn parse<'a>(message: &'a [u8], envelope: &Envelope) -> Result<Advert<'a>, Bad> {
    if envelope.ttl != TTL {
        return Err(Bad::Ttl(envelope.ttl));
    }
    let v6 = envelope.to.is_ipv6();
    let sender = match envelope.from {
        // (A group is asked from the address that every interface has; a single machine may be asked from others.)
        IpAddr::V6(from) => v6 && !from.is_multicast() && !from.is_unspecified() && (from.is_unicast_link_local() || !envelope.to.is_multicast()),
        IpAddr::V4(from) => !v6 && !from.is_multicast() && !from.is_unspecified() && !from.is_broadcast(),
    };
    if !sender {
        return Err(Bad::Sender);
    }
    let (head, addresses) = message.split_first_chunk::<HEAD>().ok_or(Bad::Length)?;
    let [kind, id, priority, count, high, low, ..] = *head;
    if kind >> 4 != VERSION {
        return Err(Bad::Version(kind >> 4));
    }
    if kind & 0xf != ADVERTISEMENT {
        return Err(Bad::Kind(kind & 0xf));
    }
    if id == 0 {
        return Err(Bad::Id);
    }
    if count == 0 {
        return Err(Bad::NoAddresses);
    }
    if addresses.len() != usize::from(count) * if v6 { 16 } else { 4 } {
        return Err(Bad::Length);
    }
    // (The four bits before it are to be ignored.)
    let every = Every::of(u16::from_be_bytes([high & 0xf, low])).ok_or(Bad::Every)?;
    // A sum that includes its own checksum is zero.
    let sum = if checksum(message, Some(envelope)) == 0 {
        Sum::WithHeader
    } else if !v6 && checksum(message, None) == 0 {
        Sum::MessageOnly
    } else {
        return Err(Bad::Checksum);
    };
    Ok(Advert { id, priority, every, sum, addresses, v6 })
}

/// Writes a message from `from` to `to`. Of the addresses count those of their family, and no more than
/// a message has room for.
pub fn build(id: u8, priority: u8, every: Every, addresses: impl Iterator<Item = IpAddr>, from: IpAddr, to: IpAddr, sum: Sum) -> Vec<u8> {
    let [high, low] = every.0.to_be_bytes();
    let mut out = vec![VERSION << 4 | ADVERTISEMENT, id, priority, 0, high, low, 0, 0];
    for ip in addresses.filter(|ip| ip.is_ipv6() == to.is_ipv6()).take(MOST_ADDRESSES) {
        match ip {
            IpAddr::V4(ip) => out.extend(ip.octets()),
            IpAddr::V6(ip) => out.extend(ip.octets()),
        }
        out[3] += 1;
    }
    let envelope = Envelope { from, to, ttl: TTL };
    let covers = (sum == Sum::WithHeader || to.is_ipv6()).then_some(&envelope);
    let sum = checksum(&out, covers);
    out[6..8].copy_from_slice(&sum.to_be_bytes());
    out
}

/// The checksum of the internet over `message`, and over what stands for the IP header (RFC 8200, 8.1).
fn checksum(message: &[u8], envelope: Option<&Envelope>) -> u16 {
    let add = |sum: u64, bytes: &[u8]| {
        let (pairs, rest) = bytes.as_chunks::<2>();
        let sum = pairs.iter().fold(sum, |sum, pair| sum + u64::from(u16::from_be_bytes(*pair)));
        rest.iter().fold(sum, |sum, last| sum + (u64::from(*last) << 8))
    };
    let mut sum = add(0, message);
    if let Some(e) = envelope {
        for ip in [e.from, e.to] {
            sum = match ip {
                IpAddr::V4(ip) => add(sum, &ip.octets()),
                IpAddr::V6(ip) => add(sum, &ip.octets()),
            };
        }
        sum += u64::from(PROTOCOL) + message.len() as u64;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
