//! Grammar of RFC 7239 `Forwarded` values, read as http_ext.c does. Each reader takes the rest of
//! the input and advances it past what it accepts. A failure is final: the caller gives up.
//! The reading is bounded by the address lengths the C code uses (15 bytes for IPv4, 45 for IPv6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest text taken for an IPv4 address (`INET_ADDRSTRLEN - 1`).
const IPV4_MAX: usize = 15;
/// Longest text taken for an IPv6 address (`INET6_ADDRSTRLEN - 1`).
const IPV6_MAX: usize = 45;

/// The nodename of a `for` or `by` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name<'a> {
    Unknown,
    /// An obfuscated identifier, without its `_`.
    Obfs(&'a [u8]),
    Ip(IpAddr),
}

/// The nodeport of a node: absent, a number, or an obfuscated identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port<'a> {
    Absent,
    Number(u16),
    Obfs(&'a [u8]),
}

/// A `for` or `by` value. `raw` is the text without the quotes around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node<'a> {
    pub raw: &'a [u8],
    pub name: Name<'a>,
    pub port: Port<'a>,
}

/// The fields of a `Forwarded` value that were read. A field is `None` when it is absent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// `proto`: true for `https`, false for `http`.
    pub https: Option<bool>,
    pub host: Option<&'a [u8]>,
    pub for_: Option<Node<'a>>,
    pub by: Option<Node<'a>>,
}

impl Header<'_> {
    /// Whether all four fields were read; the reader then stops, as HAProxy does.
    fn complete(&self) -> bool {
        self.https.is_some() && self.host.is_some() && self.for_.is_some() && self.by.is_some()
    }

    /// Whether at least one field was read.
    pub fn any(&self) -> bool {
        self.https.is_some() || self.host.is_some() || self.for_.is_some() || self.by.is_some()
    }
}

/// Whether `c` may appear in an obfuscated identifier.
pub fn is_obfs_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')
}

/// Moves `s` past `n` bytes. `n` is never past the end where it is used, but `get` keeps it safe.
fn eat(s: &mut &[u8], n: usize) {
    *s = s.get(n..).unwrap_or_default();
}

/// Takes the longest run of at most `max` bytes that satisfy `ok`.
fn take_while<'a>(s: &mut &'a [u8], max: usize, ok: impl Fn(u8) -> bool) -> &'a [u8] {
    let n = s.iter().take(max).take_while(|&&c| ok(c)).count();
    let head = s.get(..n).unwrap_or_default();
    eat(s, n);
    head
}

fn obfs<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    let t = take_while(s, usize::MAX, is_obfs_char);
    (!t.is_empty()).then_some(t)
}

fn ipv4(s: &mut &[u8]) -> Option<Ipv4Addr> {
    let t = take_while(s, IPV4_MAX, |c| c.is_ascii_digit() || c == b'.');
    std::str::from_utf8(t).ok()?.parse().ok()
}

/// An IPv6 address in brackets, whose last 32 bits may be written as those of IPv4 (RFC 3986 section 3.2.2, which RFC
/// 7239 refers to): the caller checks the `[`, this skips it and the `]`.
fn ipv6(s: &mut &[u8]) -> Option<Ipv6Addr> {
    eat(s, 1);
    let t = take_while(s, IPV6_MAX, |c| c.is_ascii_hexdigit() || matches!(c, b':' | b'.'));
    if s.first() != Some(&b']') {
        return None;
    }
    eat(s, 1);
    std::str::from_utf8(t).ok()?.parse().ok()
}

/// A port: decimal digits, from 1 to 65535. Leading zeros are accepted, as in HAProxy.
fn port(s: &mut &[u8]) -> Option<u16> {
    let mut v: u32 = 0;
    let mut n = 0;
    while let Some(&c) = s.get(n) {
        if !c.is_ascii_digit() {
            break;
        }
        v = v * 10 + u32::from(c - b'0');
        if v > 65535 {
            return None;
        }
        n += 1;
    }
    eat(s, n);
    if v == 0 { None } else { u16::try_from(v).ok() }
}

/// A `host` value. Unquoted, it is a name or IPv4 address without a port; quoted, it may hold a
/// bracketed IPv6 address and a port. An empty value is accepted, as in HAProxy, which does not
/// accept a name with a hyphen.
fn host<'a>(s: &mut &'a [u8], quoted: bool) -> Option<&'a [u8]> {
    let start = *s;
    if s.is_empty() {
        return None;
    }
    if quoted && s.first() == Some(&b'[') {
        ipv6(s)?;
    } else {
        take_while(s, usize::MAX, |c| c.is_ascii_alphanumeric() || b".-_".contains(&c));
    }
    if s.first() == Some(&b':') {
        if !quoted {
            return None;
        }
        eat(s, 1);
        port(s)?;
    }
    start.get(..start.len() - s.len())
}

/// A nodename: `_obfs`, `unknown`, a bracketed IPv6 address (quoted only) or an IPv4 address.
fn name<'a>(s: &mut &'a [u8], quoted: bool) -> Option<Name<'a>> {
    let c = *s.first()?;
    match c {
        b'_' => {
            eat(s, 1);
            obfs(s).map(Name::Obfs)
        }
        b'u' => {
            if !s.starts_with(b"unknown") {
                return None;
            }
            eat(s, 7);
            Some(Name::Unknown)
        }
        b'[' if quoted => ipv6(s).map(|a| Name::Ip(IpAddr::V6(a))),
        _ => ipv4(s).map(|a| Name::Ip(IpAddr::V4(a))),
    }
}

/// A nodeport: `_obfs` or a port number.
fn node_port<'a>(s: &mut &'a [u8]) -> Option<Port<'a>> {
    if s.first() == Some(&b'_') {
        eat(s, 1);
        return obfs(s).map(Port::Obfs);
    }
    port(s).map(Port::Number)
}

/// A `for` or `by` node. `quoted` says whether the value was quoted, which allows IPv6 and a
/// port. Trailing bytes after the node are left in `s`; the callers that check a whole header
/// look at them, the converters that take a node do not.
pub fn node<'a>(s: &mut &'a [u8], quoted: bool) -> Option<Node<'a>> {
    let start = *s;
    let name = name(s, quoted)?;
    let port = if s.first() == Some(&b':') {
        if !quoted {
            return None;
        }
        eat(s, 1);
        if s.is_empty() {
            return None;
        }
        node_port(s)?
    } else {
        Port::Absent
    };
    let raw = start.get(..start.len() - s.len())?;
    Some(Node { raw, name, port })
}

fn proto(s: &mut &[u8]) -> Option<bool> {
    if !s.starts_with(b"http") {
        return None;
    }
    eat(s, 4);
    let https = s.first() == Some(&b's');
    if https {
        eat(s, 1);
    }
    Some(https)
}

/// Whether `s` starts with `key` and has at least one byte after it (HAProxy's `istlen > n`).
fn has(s: &[u8], key: &[u8]) -> bool {
    s.len() > key.len() && s.starts_with(key)
}

/// Skips an opening quote; reports whether there was one.
fn take_quote(s: &mut &[u8]) -> bool {
    if s.first() == Some(&b'"') {
        eat(s, 1);
        true
    } else {
        false
    }
}

/// Reads a whole `Forwarded` value (`http_validate_7239_header` with every field wanted).
/// `None` means the value is not compliant. Fields are read in order, each at most once; once
/// all four are read the rest is not looked at, as in HAProxy.
pub fn parse(hdr: &[u8]) -> Option<Header<'_>> {
    let mut h = Header::default();
    let mut s = hdr;
    let mut first = true;
    while !s.is_empty() && !h.complete() {
        if !first {
            if s.first() != Some(&b';') {
                return None;
            }
            eat(&mut s, 1);
        }
        first = false;
        let mut quoted = false;
        if h.for_.is_none() && has(s, b"for=") {
            eat(&mut s, 4);
            quoted = take_quote(&mut s);
            h.for_ = Some(node(&mut s, quoted)?);
        } else if h.by.is_none() && has(s, b"by=") {
            eat(&mut s, 3);
            quoted = take_quote(&mut s);
            h.by = Some(node(&mut s, quoted)?);
        } else if h.host.is_none() && has(s, b"host=") {
            eat(&mut s, 5);
            quoted = take_quote(&mut s);
            h.host = Some(host(&mut s, quoted)?);
        } else if h.https.is_none() && has(s, b"proto=") {
            eat(&mut s, 6);
            h.https = Some(proto(&mut s)?);
        } else {
            return None;
        }
        if quoted {
            if s.first() != Some(&b'"') {
                return None;
            }
            eat(&mut s, 1);
        }
    }
    Some(h)
}
