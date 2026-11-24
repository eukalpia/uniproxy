//! PROXY protocol v1 and v2 (sans-IO).
//!
//! Spec: `reference/haproxy/doc/proxy-protocol.txt`. See `docs/learn/06-proxy-protocol.md`
//! for the strictness rules and the decisions taken where the spec is ambiguous.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Connection endpoints carried by a PROXY header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeader {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Result of a successfully parsed PROXY header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyInfo {
    /// The connection was relayed on behalf of `src` (client) towards `dst` (listener).
    Proxied(ProxyHeader),
    /// `LOCAL` (v2) or `UNKNOWN` (v1): use the real socket endpoints.
    Local,
}

/// Reasons a PROXY header is rejected. Partial input is not an error; see [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    /// The bytes are neither a v1 nor a v2 header prefix.
    NotProxyHeader,
    /// A v1 line does not match `PROXY (TCP4|TCP6) src dst sport dport CRLF` exactly.
    MalformedV1,
    /// A v1 line has no CRLF within the first 107 bytes.
    V1TooLong,
    /// v2 version nibble is not 2. Carries the nibble.
    UnsupportedVersion(u8),
    /// v2 command nibble is neither LOCAL (0) nor PROXY (1). Carries the nibble.
    UnsupportedCommand(u8),
    /// v2 family/protocol byte is not a value the spec allows. Carries the byte.
    InvalidFamily(u8),
    /// v2 family/protocol byte is valid but not supported here (UDP, AF_UNIX). Carries the byte.
    Unsupported(u8),
    /// v2 address length is smaller than the family requires.
    AddressTooShort { family: u8, len: u16 },
    /// v2 header (16 + length field) exceeds [`MAX_V2_HEADER`]. Carries the total size.
    HeaderTooLarge { len: usize },
    /// A v2 TLV's length runs past the end of the header.
    MalformedTlv,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotProxyHeader => write!(f, "not a PROXY protocol header"),
            Self::MalformedV1 => write!(f, "malformed PROXY v1 line"),
            Self::V1TooLong => write!(f, "PROXY v1 line has no CRLF within {MAX_V1_LINE} bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported PROXY v2 version {v}"),
            Self::UnsupportedCommand(c) => write!(f, "unsupported PROXY v2 command {c}"),
            Self::InvalidFamily(b) => write!(f, "invalid PROXY v2 family byte {b:#04x}"),
            Self::Unsupported(b) => write!(f, "unsupported PROXY v2 family byte {b:#04x}"),
            Self::AddressTooShort { family, len } => {
                write!(
                    f,
                    "PROXY v2 address length {len} too short for family {family:#04x}"
                )
            }
            Self::HeaderTooLarge { len } => {
                write!(f, "PROXY v2 header of {len} bytes exceeds limit")
            }
            Self::MalformedTlv => write!(f, "malformed PROXY v2 TLV"),
        }
    }
}

impl std::error::Error for ProxyError {}

/// Longest v1 line, CRLF included.
pub const MAX_V1_LINE: usize = 107;
/// Largest accepted v2 header (16-byte fixed part, address block, TLVs).
pub const MAX_V2_HEADER: usize = 4096;

/// Appends a v1 line for `h`. Mixed IPv4/IPv6 endpoints cannot be written as TCP4 or TCP6,
/// so they are written as `PROXY UNKNOWN`.
pub fn encode_v1(h: &ProxyHeader, out: &mut Vec<u8>) {
    let line = match (h.src, h.dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        ),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        ),
        _ => String::from("PROXY UNKNOWN\r\n"),
    };
    out.extend_from_slice(line.as_bytes());
}

/// Appends a v2 binary header for `h`. Mixed IPv4/IPv6 endpoints are written as LOCAL.
pub fn encode_v2(h: &ProxyHeader, out: &mut Vec<u8>) {
    out.extend_from_slice(&V2_SIG);
    match (h.src, h.dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            out.push(V2_VERSION | CMD_PROXY);
            out.push(FAM_INET_STREAM);
            out.extend_from_slice(&(V2_ADDR_LEN_INET as u16).to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            out.push(V2_VERSION | CMD_PROXY);
            out.push(FAM_INET6_STREAM);
            out.extend_from_slice(&(V2_ADDR_LEN_INET6 as u16).to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        _ => {
            out.push(V2_VERSION | CMD_LOCAL);
            out.push(FAM_UNSPEC);
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
}

/// Parses a PROXY header at the start of `buf`.
///
/// * `Ok(Some((info, n)))`: header is complete; `n` bytes of `buf` belong to it.
/// * `Ok(None)`: `buf` is a valid prefix of a header and more bytes are needed.
/// * `Err(_)`: `buf` cannot be the start of a valid header.
pub fn parse(buf: &[u8]) -> Result<Option<(ProxyInfo, usize)>, ProxyError> {
    match buf.first() {
        None => Ok(None),
        Some(&V2_FIRST_BYTE) => parse_v2(buf),
        Some(_) => parse_v1(buf),
    }
}

// ------------------------------------------------------------------ constants

const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const V2_FIRST_BYTE: u8 = V2_SIG[0];
const V2_FIXED_LEN: usize = 16;
const V2_VERSION: u8 = 0x20;
const CMD_LOCAL: u8 = 0x00;
const CMD_PROXY: u8 = 0x01;
const FAM_UNSPEC: u8 = 0x00;
const FAM_INET_STREAM: u8 = 0x11;
const FAM_INET6_STREAM: u8 = 0x21;
const V2_ADDR_LEN_INET: usize = 12;
const V2_ADDR_LEN_INET6: usize = 36;
const V1_PREFIX: &[u8] = b"PROXY ";
const V1_CRLF: &[u8] = b"\r\n";

// ------------------------------------------------------------------ v2

/// Address family of a v2 PROXY command, from the family byte.
#[derive(Clone, Copy, PartialEq, Eq)]
enum V2Family {
    Unspec,
    Inet,
    Inet6,
}

fn v2_family(fam: u8) -> Result<V2Family, ProxyError> {
    match fam {
        FAM_UNSPEC => Ok(V2Family::Unspec),
        FAM_INET_STREAM => Ok(V2Family::Inet),
        FAM_INET6_STREAM => Ok(V2Family::Inet6),
        // Valid per spec, but UDP and AF_UNIX are not relayed by this implementation.
        0x12 | 0x22 | 0x31 | 0x32 => Err(ProxyError::Unsupported(fam)),
        _ => Err(ProxyError::InvalidFamily(fam)),
    }
}

fn parse_v2(buf: &[u8]) -> Result<Option<(ProxyInfo, usize)>, ProxyError> {
    let sig_seen = buf.len().min(V2_SIG.len());
    if buf[..sig_seen] != V2_SIG[..sig_seen] {
        return Err(ProxyError::NotProxyHeader);
    }
    if buf.len() < 13 {
        return Ok(None);
    }
    let version = buf[12] >> 4;
    if version != 2 {
        return Err(ProxyError::UnsupportedVersion(version));
    }
    let command = buf[12] & 0x0F;
    if command != CMD_LOCAL && command != CMD_PROXY {
        return Err(ProxyError::UnsupportedCommand(command));
    }
    if buf.len() < 14 {
        return Ok(None);
    }
    let fam = buf[13];
    // LOCAL ignores the family byte (spec: the protocol block is discarded).
    let family = if command == CMD_PROXY {
        v2_family(fam)?
    } else {
        V2Family::Unspec
    };
    if buf.len() < V2_FIXED_LEN {
        return Ok(None);
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = V2_FIXED_LEN + len;
    if total > MAX_V2_HEADER {
        return Err(ProxyError::HeaderTooLarge { len: total });
    }
    let min_addr_len = match family {
        V2Family::Unspec => 0,
        V2Family::Inet => V2_ADDR_LEN_INET,
        V2Family::Inet6 => V2_ADDR_LEN_INET6,
    };
    if command == CMD_PROXY && len < min_addr_len {
        return Err(ProxyError::AddressTooShort {
            family: fam,
            len: len as u16,
        });
    }
    if buf.len() < total {
        return Ok(None);
    }
    let body = &buf[V2_FIXED_LEN..total];
    let info = match (command, family) {
        (CMD_LOCAL, _) | (_, V2Family::Unspec) => ProxyInfo::Local,
        (_, V2Family::Inet) => {
            let (addrs, tlvs) = body.split_at(V2_ADDR_LEN_INET);
            check_tlvs(tlvs)?;
            let src = Ipv4Addr::new(addrs[0], addrs[1], addrs[2], addrs[3]);
            let dst = Ipv4Addr::new(addrs[4], addrs[5], addrs[6], addrs[7]);
            let sport = u16::from_be_bytes([addrs[8], addrs[9]]);
            let dport = u16::from_be_bytes([addrs[10], addrs[11]]);
            ProxyInfo::Proxied(ProxyHeader {
                src: SocketAddr::new(IpAddr::V4(src), sport),
                dst: SocketAddr::new(IpAddr::V4(dst), dport),
            })
        }
        (_, V2Family::Inet6) => {
            let (addrs, tlvs) = body.split_at(V2_ADDR_LEN_INET6);
            check_tlvs(tlvs)?;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&addrs[0..16]);
            dst.copy_from_slice(&addrs[16..32]);
            let sport = u16::from_be_bytes([addrs[32], addrs[33]]);
            let dport = u16::from_be_bytes([addrs[34], addrs[35]]);
            ProxyInfo::Proxied(ProxyHeader {
                src: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), sport),
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), dport),
            })
        }
    };
    Ok(Some((info, total)))
}

/// Walks TLVs (type, 2-byte length, value). Values are not interpreted; a TLV whose
/// declared length runs past the end of the header is an error.
fn check_tlvs(mut tlvs: &[u8]) -> Result<(), ProxyError> {
    while !tlvs.is_empty() {
        if tlvs.len() < 3 {
            return Err(ProxyError::MalformedTlv);
        }
        let value_len = u16::from_be_bytes([tlvs[1], tlvs[2]]) as usize;
        let rest = tlvs.get(3 + value_len..).ok_or(ProxyError::MalformedTlv)?;
        tlvs = rest;
    }
    Ok(())
}

// ------------------------------------------------------------------ v1

fn parse_v1(buf: &[u8]) -> Result<Option<(ProxyInfo, usize)>, ProxyError> {
    let prefix_seen = buf.len().min(V1_PREFIX.len());
    if buf[..prefix_seen] != V1_PREFIX[..prefix_seen] {
        return Err(ProxyError::NotProxyHeader);
    }
    if buf.len() < V1_PREFIX.len() {
        return Ok(None);
    }
    let window = &buf[..buf.len().min(MAX_V1_LINE)];
    match window.windows(2).position(|w| w == V1_CRLF) {
        Some(i) => {
            let info = parse_v1_line(&buf[V1_PREFIX.len()..i])?;
            Ok(Some((info, i + 2)))
        }
        None if buf.len() >= MAX_V1_LINE => Err(ProxyError::V1TooLong),
        None => {
            check_v1_partial(&buf[V1_PREFIX.len()..])?;
            Ok(None)
        }
    }
}

/// Address kind demanded by the TCP4/TCP6 protocol token.
#[derive(Clone, Copy)]
enum V1Field {
    Ip4,
    Ip6,
    Port,
}

fn v1_field(kind: &str, index: usize) -> Option<V1Field> {
    match (index, kind) {
        (1 | 2, "TCP4") => Some(V1Field::Ip4),
        (1 | 2, "TCP6") => Some(V1Field::Ip6),
        (3 | 4, _) => Some(V1Field::Port),
        _ => None,
    }
}

/// Parses a complete v1 line body (between `PROXY ` and CRLF, CRLF excluded).
fn parse_v1_line(body: &[u8]) -> Result<ProxyInfo, ProxyError> {
    // UNKNOWN: anything may follow, up to CRLF.
    if body.starts_with(b"UNKNOWN") && (body.len() == 7 || body[7] == b' ') {
        return Ok(ProxyInfo::Local);
    }
    let text = std::str::from_utf8(body).map_err(|_| ProxyError::MalformedV1)?;
    let fields: Vec<&str> = text.split(' ').collect();
    if fields.len() != 5 {
        return Err(ProxyError::MalformedV1);
    }
    let (src_ip, dst_ip) = match fields[0] {
        "TCP4" => (
            parse_ipv4_strict(fields[1]).map(IpAddr::V4),
            parse_ipv4_strict(fields[2]).map(IpAddr::V4),
        ),
        "TCP6" => (
            fields[1].parse::<Ipv6Addr>().ok().map(IpAddr::V6),
            fields[2].parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        ),
        _ => return Err(ProxyError::MalformedV1),
    };
    let src_ip = src_ip.ok_or(ProxyError::MalformedV1)?;
    let dst_ip = dst_ip.ok_or(ProxyError::MalformedV1)?;
    let sport = parse_port_strict(fields[3]).ok_or(ProxyError::MalformedV1)?;
    let dport = parse_port_strict(fields[4]).ok_or(ProxyError::MalformedV1)?;
    Ok(ProxyInfo::Proxied(ProxyHeader {
        src: SocketAddr::new(src_ip, sport),
        dst: SocketAddr::new(dst_ip, dport),
    }))
}

/// Checks that a v1 line still being received (no CRLF yet, fewer than 107 bytes) can still
/// become a valid line. IPv6 text is checked approximately here; std does the exact check
/// once the line is complete.
fn check_v1_partial(body: &[u8]) -> Result<(), ProxyError> {
    if body.starts_with(b"UNKNOWN") && matches!(body.get(7), None | Some(b' ') | Some(b'\r')) {
        return Ok(());
    }
    // A trailing CR may be the start of the CRLF; anything else must be a token byte.
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    if !body.is_ascii() || body.contains(&b'\r') {
        return Err(ProxyError::MalformedV1);
    }
    let text = std::str::from_utf8(body).map_err(|_| ProxyError::MalformedV1)?;
    let tokens: Vec<&str> = text.split(' ').collect();
    if tokens.len() == 1 {
        let t = tokens[0];
        return if ["TCP4", "TCP6", "UNKNOWN"].iter().any(|p| p.starts_with(t)) {
            Ok(())
        } else {
            Err(ProxyError::MalformedV1)
        };
    }
    let kind = tokens[0];
    if kind != "TCP4" && kind != "TCP6" {
        return Err(ProxyError::MalformedV1);
    }
    if tokens.len() > 5 {
        return Err(ProxyError::MalformedV1);
    }
    let last = tokens.len() - 1;
    for (index, token) in tokens.iter().enumerate().skip(1) {
        let field = v1_field(kind, index).ok_or(ProxyError::MalformedV1)?;
        let ok = if index < last {
            match field {
                V1Field::Ip4 => parse_ipv4_strict(token).is_some(),
                V1Field::Ip6 => token.parse::<Ipv6Addr>().is_ok(),
                V1Field::Port => parse_port_strict(token).is_some(),
            }
        } else {
            match field {
                V1Field::Ip4 => ipv4_prefix_ok(token),
                V1Field::Ip6 => ipv6_prefix_ok(token),
                V1Field::Port => digits_prefix_ok(token, 5, 65535),
            }
        };
        if !ok {
            return Err(ProxyError::MalformedV1);
        }
    }
    Ok(())
}

/// Decimal digits without a leading zero (except "0") and value at most `max`.
/// `len` is capped at `max_len`. The empty string is a valid prefix.
fn digits_prefix_ok(s: &str, max_len: usize, max: u32) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > max_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if s.len() > 1 && s.starts_with('0') {
        return false;
    }
    s.parse::<u32>().is_ok_and(|v| v <= max)
}

fn parse_port_strict(s: &str) -> Option<u16> {
    if s.is_empty() || !digits_prefix_ok(s, 5, 65535) {
        return None;
    }
    s.parse::<u16>().ok()
}

fn parse_octet_strict(s: &str) -> Option<u8> {
    if s.is_empty() || !digits_prefix_ok(s, 3, 255) {
        return None;
    }
    s.parse::<u8>().ok()
}

/// Exactly four decimal octets separated by single dots, no leading zeros.
fn parse_ipv4_strict(s: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut octets {
        *slot = parse_octet_strict(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn ipv4_prefix_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 4 {
        return false;
    }
    let last = parts.len() - 1;
    parts.iter().enumerate().all(|(i, p)| {
        if i < last {
            parse_octet_strict(p).is_some()
        } else {
            digits_prefix_ok(p, 3, 255)
        }
    })
}

fn ipv6_prefix_ok(s: &str) -> bool {
    if s.len() > 45 || s.contains(":::") || s.matches("::").count() > 1 {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    {
        return false;
    }
    // Eight groups have seven colons; the `::` form can have eight (`::2:3:4:5:6:7:8`,
    // `1:2:3:4:5:6:7::`). More can never become a valid address.
    let colons = s.bytes().filter(|&b| b == b':').count();
    if colons > 8 || (colons == 8 && !s.contains("::")) {
        return false;
    }
    s.split(':').all(|g| {
        g.is_empty() || (g.contains('.') && g.len() <= 15) || (!g.contains('.') && g.len() <= 4)
    })
}
