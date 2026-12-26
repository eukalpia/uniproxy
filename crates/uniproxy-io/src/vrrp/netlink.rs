//! The messages by which Linux is asked for the addresses of its interfaces, and told to change them
//! (rtnetlink). Numbers are written as this machine has them.

use std::io;
use std::net::IpAddr;

use super::Assigned;

/// Types of messages.
const ERROR: u16 = 2;
const DONE: u16 = 3;
const NEW_ADDRESS: u16 = 20;
const DELETE_ADDRESS: u16 = 21;
const GET_ADDRESS: u16 = 22;

/// Flags of requests.
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const REPLACE: u16 = 0x100;
const DUMP: u16 = 0x300;
const CREATE: u16 = 0x400;

/// What a message says of an address.
const ADDRESS: u16 = 1;
const LOCAL: u16 = 2;
const CACHE_INFO: u16 = 6;
const FLAGS: u16 = 8;

/// Flags of an address.
const SECONDARY: u32 = 0x01;
const NO_DAD: u8 = 0x02;
const DAD_FAILED: u32 = 0x08;
const TENTATIVE: u32 = 0x40;
const PERMANENT: u32 = 0x80;

/// The bytes of the header, and of what follows it in a message about an address.
const HEADER: usize = 16;
const ABOUT: usize = 8;

/// `AF_INET` and `AF_INET6` of Linux.
const FAMILY_V4: u8 = 2;
const FAMILY_V6: u8 = 10;

struct Message(Vec<u8>);

impl Message {
    /// Of an interface; `flags` are those of an address.
    fn new(kind: u16, how: u16, seq: u32, v6: bool, prefix: u8, flags: u8, index: u32) -> Message {
        let mut out = vec![0; 4]; // its length, at the end
        out.extend(kind.to_ne_bytes());
        out.extend((REQUEST | how).to_ne_bytes());
        out.extend(seq.to_ne_bytes());
        out.extend([0; 4]);
        out.extend([if v6 { FAMILY_V6 } else { FAMILY_V4 }, prefix, flags, 0]);
        out.extend(index.to_ne_bytes());
        Message(out)
    }

    fn with(mut self, kind: u16, value: &[u8]) -> Message {
        self.0.extend((4 + value.len() as u16).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn with_address(self, ip: IpAddr) -> Message {
        match ip {
            IpAddr::V4(ip) => self.with(LOCAL, &ip.octets()).with(ADDRESS, &ip.octets()),
            IpAddr::V6(ip) => self.with(LOCAL, &ip.octets()).with(ADDRESS, &ip.octets()),
        }
    }

    fn done(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        self.0
    }
}

/// The interface has the address for so many seconds from now on. One of IPv6 is used at once, without
/// asking whether somebody has it (the one before may be dead only half), and never for connections that
/// begin here: it may soon be elsewhere.
pub(super) fn put(seq: u32, index: u32, ip: IpAddr, prefix: u8, seconds: u32) -> Vec<u8> {
    let v6 = ip.is_ipv6();
    let preferred = if v6 { 0 } else { seconds };
    let times: Vec<u8> = [preferred, seconds, 0, 0].iter().flat_map(|n: &u32| n.to_ne_bytes()).collect();
    let flags = if v6 { NO_DAD } else { 0 };
    Message::new(NEW_ADDRESS, ACK | CREATE | REPLACE, seq, v6, prefix, flags, index).with_address(ip).with(CACHE_INFO, &times).done()
}

pub(super) fn remove(seq: u32, index: u32, ip: IpAddr, prefix: u8) -> Vec<u8> {
    Message::new(DELETE_ADDRESS, ACK, seq, ip.is_ipv6(), prefix, 0, index).with_address(ip).done()
}

/// Asks for all addresses of an interface. (An older kernel tells those of the others too.)
pub(super) fn list(seq: u32, index: u32, v6: bool) -> Vec<u8> {
    Message::new(GET_ADDRESS, DUMP, seq, v6, 0, 0, index).done()
}

/// What the system answers.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Said {
    /// The request is done, or this is why not.
    End(Result<(), i32>),
    /// An address of the interface with this index.
    Address(u32, Assigned),
}

/// Reads the answers to request `seq` in what has come at once.
pub(super) fn read(mut bytes: &[u8], seq: u32) -> io::Result<Vec<Said>> {
    let broken = || io::Error::new(io::ErrorKind::InvalidData, "the system has said something that is no answer");
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = u32_at(bytes, 0).ok_or_else(broken)? as usize;
        let message = bytes.get(..len).filter(|m| m.len() >= HEADER).ok_or_else(broken)?;
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
        // (An answer that came too late for the request before.)
        if u32_at(message, 8) != Some(seq) {
            continue;
        }
        let body = &message[HEADER..];
        match u16_at(message, 4) {
            Some(ERROR | DONE) => {
                // The number is negative. At the end of a list it may be missing.
                let number = u32_at(body, 0).unwrap_or(0) as i32;
                out.push(Said::End(if number == 0 { Ok(()) } else { Err(number.wrapping_neg()) }));
            }
            Some(NEW_ADDRESS) => {
                let index = u32_at(body, 4).ok_or_else(broken)?;
                out.extend(address(body).map(|a| Said::Address(index, a)));
            }
            _ => {}
        }
    }
    Ok(out)
}

fn address(body: &[u8]) -> Option<Assigned> {
    let (prefix, mut flags) = (*body.get(1)?, u32::from(*body.get(2)?));
    let (mut ip, mut local, mut seconds) = (None, None, None);
    let mut rest = body.get(ABOUT..)?;
    while let Some(len) = u16_at(rest, 0).map(usize::from).filter(|len| (4..=rest.len()).contains(len)) {
        let value = &rest[4..len];
        match u16_at(rest, 2)? {
            ADDRESS => ip = to_ip(value),
            LOCAL => local = to_ip(value),
            CACHE_INFO => seconds = u32_at(value, 4),
            FLAGS => flags = u32_at(value, 0)?,
            _ => {}
        }
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(Assigned {
        ip: local.or(ip)?,
        prefix,
        seconds: seconds.filter(|s| flags & PERMANENT == 0 && *s != u32::MAX),
        secondary: flags & SECONDARY != 0,
        usable: flags & (TENTATIVE | DAD_FAILED) == 0,
    })
}

fn to_ip(value: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(value).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(value).map(IpAddr::from)).ok()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..)?.first_chunk().map(|b| u16::from_ne_bytes(*b))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk().map(|b| u32::from_ne_bytes(*b))
}

/// (The bytes are those of a machine that puts the lowest one first, as all that are tested do.)
#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_is_put_for_a_time() {
        let bytes = put(7, 3, ip("10.0.0.100"), 24, 5);
        let mut wanted = vec![60, 0, 0, 0, 20, 0, 5, 5, 7, 0, 0, 0, 0, 0, 0, 0];
        wanted.extend([2, 24, 0, 0, 3, 0, 0, 0]);
        wanted.extend([8, 0, 2, 0, 10, 0, 0, 100, 8, 0, 1, 0, 10, 0, 0, 100]);
        wanted.extend([20, 0, 6, 0, 5, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes, wanted);
    }

    #[test]
    fn one_of_ipv6_is_used_at_once_and_not_for_our_own_connections() {
        let bytes = put(7, 3, ip("fe80::64"), 64, 5);
        assert_eq!(bytes.len(), 16 + 8 + 20 + 20 + 20);
        assert_eq!(bytes[16..24], [10, 64, 2, 0, 3, 0, 0, 0]);
        assert_eq!(bytes[64..], [20, 0, 6, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn an_address_is_taken_away_and_a_list_is_asked_for() {
        let bytes = remove(8, 3, ip("10.0.0.100"), 24);
        assert_eq!(bytes[..24], [40, 0, 0, 0, 21, 0, 5, 0, 8, 0, 0, 0, 0, 0, 0, 0, 2, 24, 0, 0, 3, 0, 0, 0]);
        assert_eq!(list(9, 3, true), [24, 0, 0, 0, 22, 0, 1, 3, 9, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 3, 0, 0, 0]);
    }

    /// As the system lists them: the same message as for a new one, with more in it.
    fn listed(seq: u32, ip: IpAddr, seconds: u32, flags: u32) -> Vec<u8> {
        let times: Vec<u8> = [seconds, seconds, 1, 2].iter().flat_map(|n: &u32| n.to_ne_bytes()).collect();
        // A name of 4 letters and a zero, which is filled up.
        Message::new(NEW_ADDRESS, 2, seq, ip.is_ipv6(), 24, flags as u8, 3).with_address(ip).with(3, b"eth0\0").with(FLAGS, &flags.to_ne_bytes()).with(CACHE_INFO, &times).done()
    }

    #[test]
    fn the_addresses_of_a_list_are_read() {
        let mut bytes = listed(9, ip("10.0.0.1"), u32::MAX, PERMANENT);
        bytes.extend(listed(9, ip("10.0.0.100"), 4, SECONDARY));
        bytes.extend(listed(8, ip("10.0.0.9"), 4, 0)); // of another request
        bytes.extend(listed(9, ip("fe80::1"), 1000, TENTATIVE));
        let mut end = Message::new(DONE, 2, 9, false, 0, 0, 0).done();
        end.truncate(20);
        end[..4].copy_from_slice(&20u32.to_ne_bytes());
        end[16..20].fill(0);
        bytes.extend(end);
        let said = |ip, seconds, secondary, usable| Said::Address(3, Assigned { ip, prefix: 24, seconds, secondary, usable });
        let wanted = [
            said(ip("10.0.0.1"), None, false, true),
            said(ip("10.0.0.100"), Some(4), true, true),
            said(ip("fe80::1"), Some(1000), false, false),
            Said::End(Ok(())),
        ];
        assert_eq!(read(&bytes, 9).unwrap(), wanted);
    }

    #[test]
    fn a_refusal_has_its_number() {
        let mut bytes = vec![0; 36];
        bytes[..12].copy_from_slice(&[36, 0, 0, 0, 2, 0, 0, 0, 7, 0, 0, 0]);
        bytes[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(read(&bytes, 7).unwrap(), [Said::End(Err(1))]);
        bytes[16..20].fill(0);
        assert_eq!(read(&bytes, 7).unwrap(), [Said::End(Ok(()))]);
    }

    #[test]
    fn what_is_cut_off_is_an_error_and_no_panic() {
        let bytes = listed(9, ip("10.0.0.1"), 4, 0);
        for len in 1..bytes.len() {
            assert!(read(&bytes[..len], 9).is_err(), "{len}");
        }
        for at in 0..bytes.len() {
            let mut bytes = bytes.clone();
            for value in [0, 1, 0xff] {
                bytes[at] = value;
                let _ = read(&bytes, 9);
            }
        }
    }
}
