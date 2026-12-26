//! Writing headers.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::net::{Ipv6Addr, SocketAddr};

use uniproxy_acl::conv::crc32c;

use super::tlv::{SSL_FIXED, kind};
use super::*;

/// Appends a v1 line for `h`. Of an IPv4 and an IPv6 address the former is written as an IPv6
/// one (`::ffff:192.0.2.1`), as HAProxy does.
pub fn encode_v1(h: &ProxyHeader, out: &mut Vec<u8>) {
    let line = match (h.src, h.dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => format!("PROXY TCP4 {} {} {} {}\r\n", s.ip(), d.ip(), s.port(), d.port()),
        (s, d) => format!("PROXY TCP6 {} {} {} {}\r\n", v6(s), v6(d), s.port(), d.port()),
    };
    out.extend_from_slice(line.as_bytes());
}

/// Appends the v1 line of a connection that has no such addresses.
pub fn encode_v1_unknown(out: &mut Vec<u8>) {
    out.extend_from_slice(b"PROXY UNKNOWN\r\n");
}

/// Appends a v2 header for `h`, without fields.
pub fn encode_v2(h: &ProxyHeader, out: &mut Vec<u8>) {
    out.extend_from_slice(&V2::to(Some(h)).done());
}

fn v6(a: SocketAddr) -> Ipv6Addr {
    match a {
        SocketAddr::V4(a) => a.ip().to_ipv6_mapped(),
        SocketAddr::V6(a) => *a.ip(),
    }
}

/// What a [`kind::SSL`] field says of the client's TLS connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ssl {
    pub used: bool,
    /// It has shown a certificate: on this connection, or on an earlier one whose session goes on.
    pub cert: Option<Shown>,
    /// What is wrong with it, by the number of OpenSSL. 0: it was verified.
    pub fault: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    Now,
    Before,
}

/// HAProxy `pp2-never-send-local`.
static NEVER_LOCAL: AtomicBool = AtomicBool::new(false);

/// From now on a connection of our own (a health check) says `PROXY` in its v2 header, with no
/// addresses, and not `LOCAL`: for servers that do not know that word.
pub fn never_send_local(on: bool) {
    NEVER_LOCAL.store(on, Relaxed);
}

/// A v2 header in the making. Fields that would make it longer than [`MAX_V2_HEADER`] are left
/// out: that is as much as the other side can be expected to take.
pub struct V2 {
    bytes: Vec<u8>,
    checksum: Option<usize>,
}

impl V2 {
    /// Of a connection on behalf of somebody, or of our own (`LOCAL`).
    pub fn to(h: Option<&ProxyHeader>) -> V2 {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&V2_SIG);
        match h {
            None => {
                let command = if NEVER_LOCAL.load(Relaxed) { CMD_PROXY } else { CMD_LOCAL };
                bytes.extend_from_slice(&[V2_VERSION | command, FAM_UNSPEC, 0, 0]);
            }
            Some(ProxyHeader { src: SocketAddr::V4(s), dst: SocketAddr::V4(d) }) => {
                bytes.extend_from_slice(&[V2_VERSION | CMD_PROXY, FAM_INET_STREAM, 0, 0]);
                bytes.extend_from_slice(&s.ip().octets());
                bytes.extend_from_slice(&d.ip().octets());
            }
            Some(ProxyHeader { src, dst }) => {
                bytes.extend_from_slice(&[V2_VERSION | CMD_PROXY, FAM_INET6_STREAM, 0, 0]);
                bytes.extend_from_slice(&v6(*src).octets());
                bytes.extend_from_slice(&v6(*dst).octets());
            }
        }
        if let Some(h) = h {
            bytes.extend_from_slice(&h.src.port().to_be_bytes());
            bytes.extend_from_slice(&h.dst.port().to_be_bytes());
        }
        V2 { bytes, checksum: None }
    }

    /// The same for a client that sends datagrams.
    pub fn to_datagrams(h: Option<&ProxyHeader>) -> V2 {
        /// Where the family and the kind of transport stand; the lower half is the kind.
        const TRANSPORT: usize = 13;
        const DGRAM: u8 = 2;
        let mut v2 = V2::to(h);
        if h.is_some() {
            v2.bytes[TRANSPORT] = v2.bytes[TRANSPORT] & 0xf0 | DGRAM;
        }
        v2
    }

    /// Adds a field. False: there is no room for it.
    pub fn field(&mut self, kind: u8, value: &[u8]) -> bool {
        let fits = self.bytes.len() + 3 + value.len() <= MAX_V2_HEADER;
        if fits {
            push(&mut self.bytes, kind, value);
        }
        fits
    }

    /// Adds what is known of the client's TLS connection; `more` are the fields inside of it.
    pub fn ssl(&mut self, ssl: Ssl, more: &[(u8, &[u8])]) -> bool {
        const SSL: u8 = 1;
        const CERT_CONN: u8 = 2;
        const CERT_SESS: u8 = 4;
        let cert = match ssl.cert {
            None => 0,
            Some(Shown::Now) => CERT_CONN | CERT_SESS,
            Some(Shown::Before) => CERT_SESS,
        };
        let mut value = vec![if ssl.used { SSL | cert } else { 0 }];
        // Zero for a certificate that was verified, and only then: a server that looks at
        // nothing else must not take a client without one for a verified one.
        value.extend_from_slice(&if ssl.cert.is_none() { 1 } else { ssl.fault }.to_be_bytes());
        debug_assert_eq!(value.len(), SSL_FIXED);
        for (kind, v) in more.iter().filter(|(_, v)| v.len() <= MAX_V2_HEADER) {
            push(&mut value, *kind, v);
        }
        self.field(kind::SSL, &value)
    }

    /// Adds a checksum over all of the header, also what comes after this.
    pub fn checksum(&mut self) {
        let at = self.bytes.len() + 3;
        if self.checksum.is_none() && self.field(kind::CRC32C, &[0; 4]) {
            self.checksum = Some(at);
        }
    }

    pub fn done(mut self) -> Vec<u8> {
        let len = (self.bytes.len() - V2_FIXED_LEN) as u16;
        self.bytes[14..16].copy_from_slice(&len.to_be_bytes());
        if let Some(at) = self.checksum {
            let sum = crc32c(&self.bytes).to_be_bytes();
            self.bytes[at..at + 4].copy_from_slice(&sum);
        }
        self.bytes
    }
}

fn push(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}
